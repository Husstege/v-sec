"""Role secrets under their own key (docs/ROLE_KEYS_PROTOCOL.md): a copy without the keys yields no share.

  python -B -m experiments.product_key.role_keys --software --out <folder outside the checkout>
  python -B -m experiments.product_key.role_keys --out <folder outside the checkout>          (Windows, keys A and B)

The role secrets s_A and s_B of E45 are kept, wrapped, in `server/roles/vsec-role-keys.json`, each under the prf of
its own role's key (relying party roles.vsec.test, apart from the approvals on approve.vsec.test):

  KEK     = HKDF-SHA256(ikm = prf(salt), salt = store_id, info = "vsec-role-secret-kek/v1")
  wrapped = AES-256-GCM(KEK, nonce, s_X, associated data = store_id || role || credential id)

This process is the operator: it provisions, keeps the truth in memory only, and drives the measurements. The broker
and both roles run in a separate process (`serve`) that is given only paths and key labels; at its start each role
asks its own key once and unwraps its own secret. Without it a role does not start, and the broker releases nothing.
The unit index (which opaque folder is which invoice and field) is stored encrypted under both roles.
"""

from __future__ import annotations

import argparse
import copy
import datetime as dt
import hashlib
import json
import os
import platform
import secrets
import shutil
import subprocess
import sys
import threading
import time
import uuid
from http.client import HTTPConnection
from http.server import HTTPServer
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from experiments.approval_binding import run as e34
from experiments.approval_binding.authenticator import SoftwareAuthenticator
from experiments.datalense_context.software import SoftwarePrfKey
from experiments.product_key import acceptance as acc
from experiments.product_key import coupling
from experiments.product_key import unit_release as unit
from experiments.vlm_gate import cosign

gate, vsec_broker, wire, k9 = unit.gate, unit.vsec_broker, unit.wire, unit.k9
PROTOCOL = "docs/ROLE_KEYS_PROTOCOL.md"
VERSION = "vsec-role-keys/v1"
INFO = b"vsec-role-secret-kek/v1"
INDEX_INFO = b"vsec-role-index/v1"
ROLES = ("A", "B")
ROLES_RP, ROLES_ORIGIN = "roles.vsec.test", "https://roles.vsec.test"
TARGET = gate.unit_name(vsec_broker.FIELDS["status"], 427)
WAIT_SECONDS = 60


# --- the key file --------------------------------------------------------------------------------------------------

def kek(prf_output: bytes, store_id: bytes) -> bytes:
    if len(prf_output) != 32:
        raise ValueError("prf output must be 32 bytes")
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=store_id, info=INFO).derive(prf_output)


def associated(store_id: bytes, role: str, credential_id: bytes) -> bytes:
    return store_id + role.encode() + credential_id


def provision_doc(role_secrets: dict, entries: list[dict], store_id: bytes) -> dict:
    """entries: role, label, credential_id, salt, prf (the output for that salt, asked while the key was plugged in) and
    optionally credential_public (the public credential data, for a hardware key). No secret goes into the result."""
    doc = {"version": VERSION, "store_id": store_id.hex(), "roles": {r: [] for r in ROLES}}
    for e in entries:
        nonce = secrets.token_bytes(12)
        wrapped = AESGCM(kek(e["prf"], store_id)).encrypt(nonce, role_secrets[e["role"]],
                                                           associated(store_id, e["role"], e["credential_id"]))
        item = {"label": e["label"], "credential_id": e["credential_id"].hex(), "salt": e["salt"].hex(),
                "nonce": nonce.hex(), "wrapped": wrapped.hex()}
        if e.get("credential_public"):
            item["credential_public"] = e["credential_public"]
        doc["roles"][e["role"]].append(item)
    return doc


def open_role(doc: dict, role: str, credential_id: bytes, prf_fn) -> bytes | None:
    """The role's own secret, or None: no entry for this credential, no prf result, or a failed authentication."""
    if doc.get("version") != VERSION:
        return None
    store_id = bytes.fromhex(doc["store_id"])
    for e in doc.get("roles", {}).get(role, []):
        if e["credential_id"] != credential_id.hex():
            continue
        try:
            out = prf_fn(bytes.fromhex(e["salt"]))
            return AESGCM(kek(out, store_id)).decrypt(bytes.fromhex(e["nonce"]), bytes.fromhex(e["wrapped"]),
                                                       associated(store_id, role, credential_id))
        except (InvalidTag, ValueError, RuntimeError, OSError):
            return None
        except Exception:                      # a cancelled or failed Windows prompt
            return None
    return None


def index_key(s_a: bytes, s_b: bytes) -> bytes:
    return gate.hkdf(unit.xor(gate.prf(s_a, "index"), gate.prf(s_b, "index")), INDEX_INFO)[:32]


def seal_index(index: dict, s_a: bytes, s_b: bytes, store_id: bytes) -> bytes:
    nonce = secrets.token_bytes(12)
    return nonce + AESGCM(index_key(s_a, s_b)).encrypt(nonce, json.dumps(index, sort_keys=True).encode(), store_id)


def open_index(blob: bytes, s_a: bytes, s_b: bytes, store_id: bytes) -> dict:
    return json.loads(AESGCM(index_key(s_a, s_b)).decrypt(blob[:12], blob[12:], store_id))


# --- keys ------------------------------------------------------------------------------------------------------------

class SoftRoleKey:
    """The software stand-in for a role key: a credential on roles.vsec.test that can sign (for R12) and has the two
    hmac-secret secrets of E43's software key. Saved to a file outside the server folder: that file is "the key"."""

    def __init__(self, label: str):
        self.label = label
        self.auth = SoftwareAuthenticator(ROLES_RP, ROLES_ORIGIN, "ES256")
        self.prf_key = SoftwarePrfKey()
        self.prf_key.credential_id = self.auth.credential_id
        self.credential_id = self.auth.credential_id

    def prf(self, salt: bytes) -> bytes:
        return self.prf_key.prf(salt)

    def save(self, path: Path):
        path.write_text(json.dumps({"label": self.label, "credential_id": self.credential_id.hex(),
                                    "with_uv": self.prf_key._with_uv.hex(), "without_uv": self.prf_key._without_uv.hex()}))

    @staticmethod
    def load(path: Path) -> "SoftRoleKey":
        d = json.loads(path.read_text())
        k = SoftRoleKey(d["label"])
        k.credential_id = k.prf_key.credential_id = bytes.fromhex(d["credential_id"])
        k.prf_key._with_uv, k.prf_key._without_uv = bytes.fromhex(d["with_uv"]), bytes.fromhex(d["without_uv"])
        return k


def roles_server():
    from fido2.server import Fido2Server
    from fido2.webauthn import PublicKeyCredentialParameters, PublicKeyCredentialRpEntity, PublicKeyCredentialType
    server = Fido2Server(PublicKeyCredentialRpEntity(id=ROLES_RP, name="VSEC roles"),
                         verify_origin=lambda origin: origin == ROLES_ORIGIN)
    server.timeout = 90000
    server.allowed_algorithms = [PublicKeyCredentialParameters(type=PublicKeyCredentialType.PUBLIC_KEY, alg=-7)]
    return server


def roles_client():
    from fido2.client import DefaultClientDataCollector
    from fido2.client.windows import WindowsClient
    if not WindowsClient.is_available():
        raise RuntimeError("Windows WebAuthn API unavailable")
    return WindowsClient(DefaultClientDataCollector(ROLES_ORIGIN))


def hardware_key(label: str, report: dict, credential_public: str | None = None):
    """E43's hardware key adapter on the roles relying party; with credential_public, an already registered key."""
    from fido2.webauthn import AttestedCredentialData
    from experiments.datalense_context.hardware import Key
    report.setdefault("keys", {}).setdefault(label, {})
    key = Key(label, roles_client(), roles_server(), report)
    if credential_public:
        key.credential = AttestedCredentialData(bytes.fromhex(credential_public))
    return key


# --- the server process ----------------------------------------------------------------------------------------------

class Gate:
    """A role that did not start (no key, a cancelled prompt, a wrong entry) takes part in nothing."""

    def __init__(self, host, started: bool):
        self.host, self.started = host, started

    def __getattr__(self, name):
        return getattr(self.host, name)

    def prepare(self, req, dest_pub):
        return self.host.prepare(req, dest_pub) if self.started else None

    def release(self, *args):
        return self.host.release(*args) if self.started else None


class RoleBroker(unit.UnitBroker):
    def __init__(self, repo, creds, output, port, credential, clock, s_a, s_b, lab, index, invoices):
        super().__init__(repo, creds, output, port, credential, clock, s_a, s_b, lab, index)
        self.invoices = set(invoices)
        self.hosts = [Gate(h, s is not None) for h, s in zip(self.hosts, (s_a, s_b))]
        self.original = {}


def serve(argv):
    p = argparse.ArgumentParser()
    p.add_argument("--server", type=Path, required=True)
    p.add_argument("--clients", type=Path, required=True)
    p.add_argument("--audit", type=Path, required=True)
    p.add_argument("--approver", type=Path, required=True)
    p.add_argument("--tool", type=Path, required=True)
    p.add_argument("--key", action="append", default=[],
                   help="ROLE=path of a software key, or ROLE=hardware, hardware-absent or hardware-cancel")
    a = p.parse_args(argv)
    doc = json.loads((a.server / "roles" / "vsec-role-keys.json").read_text())
    config = json.loads((a.server / "config.json").read_text())
    store_id = bytes.fromhex(doc["store_id"])
    evidence, secret = {}, {r: None for r in ROLES}
    for spec in a.key:
        role, where = spec.split("=", 1)
        try:
            if where.startswith("hardware"):
                entry = doc["roles"][role][0]
                key = hardware_key(role, evidence, entry.get("credential_public"))
                console_wait(CONSOLE_TEXT[where].format(role=role))
                cred = bytes.fromhex(entry["credential_id"])
            else:
                key = SoftRoleKey.load(Path(where))
                cred = key.credential_id
            secret[role] = open_role(doc, role, cred, key.prf)
        except Exception as error:
            evidence.setdefault("errors", {})[role] = f"{type(error).__name__}: {error}"
    s_a, s_b = secret["A"], secret["B"]
    started = {r: secret[r] is not None for r in ROLES}
    index, positive = {}, None
    if s_a is not None and s_b is not None:
        index = open_index((a.server / "index.bin").read_bytes(), s_a, s_b, store_id)
        contexts = [unit.unit_context(s_a, s_b, name) for name in index]
        positive = len({x for o in unit.count_open(a.tool, a.server / "lab", contexts) for x in o})
        del contexts
    a.clients.mkdir(parents=True, exist_ok=True)
    http = HTTPServer(("127.0.0.1", 0), vsec_broker.Handler)
    broker = http.broker = RoleBroker(e34.ROOT, a.clients, a.audit, http.server_port,
                                      bytes.fromhex(a.approver.read_text().strip()), e34hw_clock(), s_a, s_b,
                                      a.server / "lab", index, config["invoices"])
    threading.Thread(target=http.serve_forever, daemon=True).start()
    del s_a, s_b, secret
    say({"pid": os.getpid(), "argv": sys.argv[1:], "roles_started": started, "positive_control": positive,
         "port": http.server_port, "key_evidence": evidence})
    for line in sys.stdin:
        cmd = json.loads(line)
        op = cmd["op"]
        try:
            if op == "issue":
                out = {"record": broker.issue(cmd["label"], cmd["fields"], cmd["minutes"], cmd["purpose"])}
            elif op == "submit":
                ok, reason = broker.submit(cmd["record"], cmd["assertion"])
                out = {"ok": ok, "reason": reason}
            elif op == "reregister":
                key = broker.label_key(cmd["label"])
                broker.original.setdefault(key, broker.registry[key])
                dest = wire.public_der(X25519PrivateKey.generate())
                broker.registry[key] = (cmd["label"], dest)
                out = {"dest_sha256": hashlib.sha256(dest).hexdigest()}
            elif op == "restore":
                key = broker.label_key(cmd["label"])
                broker.registry[key] = broker.original.pop(key)
                out = {"dest_sha256": hashlib.sha256(broker.registry[key][1]).hexdigest()}
            elif op == "freeze":
                by = cmd["by"]
                sig = broker.hosts[0].keys.sign(by, cosign.freeze_message(by, 1, 0))
                out = {"accepted": [h.freeze(by, sig, 1, 0) for h in broker.hosts]}
            elif op == "quit":
                say({"bye": True})
                break
            else:
                out = {"error": "unknown op"}
        except Exception as error:
            out = {"error": f"{type(error).__name__}: {error}"}
        say(out)
    http.shutdown()
    http.server_close()
    return 0


CONSOLE_TEXT = {
    "hardware": "Rol {role}: steek ALLEEN sleutel {role} in (de andere eruit). Druk op Enter en raak sleutel {role} aan "
                "als Windows erom vraagt (PIN en aanraking).",
    "hardware-absent": "Rol {role}: sleutel {role} zit er NIET in. Druk op Enter en ANNULEER de vraag van Windows.",
    "hardware-cancel": "Rol {role}: steek sleutel {role} in, druk op Enter en ANNULEER de vraag van Windows BEWUST.",
}


def console_wait(text):
    """Talk to the operator through the console itself: this process's standard streams are the operator's pipe."""
    names = ("CONOUT$", "CONIN$") if os.name == "nt" else ("/dev/tty", "/dev/tty")
    with open(names[0], "w") as out, open(names[1]) as inp:
        out.write(f"\n{text}\nDruk op Enter... ")
        out.flush()
        inp.readline()


def e34hw_clock():
    class WallClock:
        def now(self):
            return int(time.time())
    return WallClock()


def say(obj):
    sys.stdout.write(json.dumps(obj, default=str) + "\n")
    sys.stdout.flush()


class Server:
    """The operator's handle on one server process."""

    def __init__(self, run: Path, n: int, keys: list[str], tool: Path, approver: Path):
        self.run, self.n, self.tool = run, n, tool
        self.clients = run / f"clients-{n}"
        self.audit = run / "server" / f"audit-{n}.jsonl"
        self.received = run / f"received-{n}"
        self.received.mkdir()
        self.log = (run / f"server-{n}.log").open("w")
        args = [sys.executable, "-B", "-m", "experiments.product_key.role_keys", "serve", "--server", str(run / "server"),
                "--clients", str(self.clients), "--audit", str(self.audit), "--approver", str(approver),
                "--tool", str(tool)] + [x for k in keys for x in ("--key", k)]
        self.proc = subprocess.Popen(args, cwd=acc.ROOT, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self.log,
                                     text=True, env=dict(os.environ))
        first = self.proc.stdout.readline()
        if not first:
            raise RuntimeError(f"server {n} did not start; see server-{n}.log")
        self.start = json.loads(first)
        self.cfg = {c: json.loads((self.clients / f"{c}.json").read_bytes()) for c in k9.CLIENTS}
        self.count = 0

    def call(self, **cmd):
        self.proc.stdin.write(json.dumps(cmd, default=str) + "\n")
        self.proc.stdin.flush()
        out = json.loads(self.proc.stdout.readline())
        if "error" in out:
            raise RuntimeError(out["error"])
        return out

    def close(self):
        if self.proc.poll() is None:
            try:
                self.call(op="quit")
            except Exception:
                pass
            try:
                self.proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        self.log.close()

    def events(self):
        return [json.loads(line)["event"] for line in self.audit.read_bytes().splitlines()] if self.audit.exists() else []

    def lookup(self, client, field, invoice):
        msg = coupling.signed_request(self.cfg[client], field, invoice)
        conn = HTTPConnection("127.0.0.1", self.start["port"], timeout=30)
        try:
            conn.request("POST", "/lookup", wire.canonical(msg), {"Content-Type": "application/json"})
            response = conn.getresponse()
            raw = response.read()
        finally:
            conn.close()
        self.count += 1
        (self.received / f"response-{self.count:02d}.bin").write_bytes(raw)
        event = [e for e in self.events() if e["kind"] == "lookup"][-1]
        row = dict(result=event["result"], shares=event["shares"], pack_bytes=event["pack_bytes"], value=None, context=None)
        body = json.loads(raw)["body"] if response.status == 200 else {}
        if body.get("result") == "released":
            try:
                context, rows = unit.Recipient(self.cfg[client], self.tool, self.received).open(body, self.count)
            except Exception:
                context, rows = None, []
            row.update(value=rows[0]["value"] if rows else None, context=context)
        return row


# --- the operator ----------------------------------------------------------------------------------------------------

class Operator:
    """Asks the operator (hardware) or nobody (software)."""

    def __init__(self, hardware: bool):
        self.hardware = hardware

    def say(self, text):
        if self.hardware:
            input(f"\n{text}\nDruk op Enter als dat klaar is... ")


def flip(doc: dict, role: str, field: str) -> dict:
    d = copy.deepcopy(doc)
    if field == "store_id":
        raw = bytearray(bytes.fromhex(d["store_id"]))
        raw[0] ^= 1
        d["store_id"] = raw.hex()
    else:
        e = d["roles"][role][0]
        raw = bytearray(bytes.fromhex(e[field]))
        raw[0] ^= 1
        e[field] = raw.hex()
    return d


def lookup_row(row):
    return {k: row[k] for k in ("result", "shares", "pack_bytes")} | {"value_present": row["value"] is not None}


def experiment(out: Path, hardware: bool, report: dict) -> dict:
    op = Operator(hardware)
    report.update(run_id=out.name, protocol=PROTOCOL, arm="hardware" if hardware else "software",
                  git_commit=acc.git("rev-parse", "HEAD"),
                  git_dirty=bool(acc.git("status", "--porcelain", "--untracked-files=all")),
                  python=platform.python_version(), platform=platform.platform(), operator_pid=os.getpid(),
                  sources={p: acc.sha(acc.ROOT / p) for p in (
                      "experiments/product_key/role_keys.py", "experiments/product_key/unit_release.py",
                      "experiments/product_key/tool/Program.cs", "experiments/approval_binding/run.py",
                      "experiments/datalense_context/hardware.py", "experiments/datalense_context/software.py",
                      "experiments/k9_vault/vsec_direct/broker.py", "experiments/vlm_gate/cosign.py", PROTOCOL)},
                  situations={}, deviations=[], phase="build")
    S = report["situations"]
    built = acc.build(out / "build")
    tool, media = built["tool"], built["media"]
    cells = unit.sealed_manifest.cells()
    truth_values = {(c["invoice"], c["field"]): c["value"] for c in cells}

    # Provisioning: the only moment one process holds both secrets and all contexts.
    report["phase"] = "provisioning"
    server = out / "server"
    (server / "roles").mkdir(parents=True)
    s = {"A": secrets.token_bytes(32), "B": secrets.token_bytes(32)}
    store_id = secrets.token_bytes(16)
    index = unit.provision(server / "lab", cells, media, s["A"], s["B"])
    contexts = {name: unit.unit_context(s["A"], s["B"], name) for name in index}
    (server / "config.json").write_text(json.dumps({"invoices": sorted({c["invoice"] for c in cells})}))
    (server / "index.bin").write_bytes(seal_index(index, s["A"], s["B"], store_id))
    keys_dir = out / "keys"                 # in software these files are the keys; never part of a copy
    keys_dir.mkdir()
    prf_outputs, keks, entries, role_keys = {}, {}, [], {}
    if hardware:
        hw_report = report.setdefault("webauthn_roles", {})
        for role in ROLES:
            op.say(f"Steek alleen sleutel {role} in (de andere eruit). Windows vraagt om registratie voor rol {role} "
                   "(PIN en aanraking), en daarna om het geheim voor het verpakken.")
            key = hardware_key(role, hw_report)
            key.enroll()
            salt = secrets.token_bytes(32)
            out_prf = key.prf(salt)
            role_keys[role] = key
            entries.append(dict(role=role, label=role, credential_id=key.credential.credential_id, salt=salt,
                                prf=out_prf, credential_public=bytes(key.credential).hex()))
            prf_outputs[f"prf_{role}"] = out_prf
    else:
        for label, role in (("A", "A"), ("B", "B"), ("A2", "A")):
            key = SoftRoleKey(label)
            key.save(keys_dir / f"{label}.json")
            role_keys[label] = key
            salt = secrets.token_bytes(32)
            out_prf = key.prf(salt)
            entries.append(dict(role=role, label=label, credential_id=key.credential_id, salt=salt, prf=out_prf))
            prf_outputs[f"prf_{label}"] = out_prf
    for e in entries:
        keks[f"kek_{e['label']}"] = kek(e["prf"], store_id)
    doc = provision_doc(s, entries, store_id)
    key_file = server / "roles" / "vsec-role-keys.json"
    key_file.write_text(json.dumps(doc, indent=1))
    needles = {"s_A": s["A"], "s_B": s["B"], **prf_outputs, **keks,
               **{f"C {name}": c for name, c in contexts.items()}}
    report["truth_sha256"] = {"s_A": hashlib.sha256(s["A"]).hexdigest(), "s_B": hashlib.sha256(s["B"]).hexdigest(),
                              "store_id": store_id.hex()}
    positive = len({x for o in unit.count_open(tool, server / "lab", list(contexts.values())) for x in o})
    hits = unit.search([server], needles)
    S["R1"] = {"files_searched": sum(1 for p in server.rglob("*") if p.is_file()), "hits": hits,
               "positive_control_packs_opened": positive, "packs": len(index)}

    # R4, R6 and (software) R7: the key file on its own. The same open_role is what each role uses at its start.
    report["phase"] = "key_file"
    doc = json.loads(key_file.read_text())
    ent = {e["role"] + ":" + e["label"]: e for e in entries}
    cache = {(e["label"], e["salt"]): e["prf"] for e in entries}

    def cached(label):
        return lambda salt: cache[(label, salt)]

    cred = {e["label"]: e["credential_id"] for e in entries}
    if hardware:
        op.say("R4: steek ALLEEN sleutel B in (A eruit). Windows vraagt sleutel B één keer: raak B aan.")
        b_for_a = role_keys["B"].prf(ent["A:A"]["salt"])
        op.say("R4 en R6: steek ALLEEN sleutel A in (B eruit). Windows vraagt sleutel A twee keer: raak A telkens aan.")
        a_for_b = role_keys["A"].prf(ent["B:B"]["salt"])
    else:
        b_for_a = role_keys["B"].prf(ent["A:A"]["salt"])
        a_for_b = role_keys["A"].prf(ent["B:B"]["salt"])
    salted = flip(doc, "A", "salt")
    a_salted = role_keys["A"].prf(bytes.fromhex(salted["roles"]["A"][0]["salt"]))
    r4 = {"role_A_entry_with_key_B": open_role(doc, "A", cred["A"], lambda salt: b_for_a) is not None,
          "role_B_entry_with_key_A": open_role(doc, "B", cred["B"], lambda salt: a_for_b) is not None}
    moved = copy.deepcopy(doc)
    moved["roles"]["B"] = [e for e in moved["roles"]["A"] if e["label"] == "A"]
    r4["role_A_entry_moved_to_role_B"] = open_role(moved, "B", cred["A"], cached("A")) is not None
    S["R4"] = {"unwrapped": sum(r4.values()), "cases": r4}
    r6 = {}
    for field in ("wrapped", "nonce", "credential_id", "store_id"):
        d = flip(doc, "A", field)
        r6[field] = open_role(d, "A", cred["A"] if field != "credential_id" else bytes.fromhex(d["roles"]["A"][0]["credential_id"]),
                              cached("A")) is not None
    r6["salt"] = open_role(salted, "A", cred["A"], lambda salt: a_salted) is not None
    S["R6"] = {"unwrapped": sum(r6.values()), "cases": r6}
    if not hardware:
        a2 = open_role(doc, "A", cred["A2"], role_keys["A2"].prf)
        S["R7"] = {"backup_opens_role_A": a2 is not None, "same_secret": a2 == s["A"]}

    # The approver: a separate credential on approve.vsec.test.
    report["phase"] = "approver"
    approver_file = out / "approver-credential.hex"
    if hardware:
        op.say("Goedkeurder: steek ALLEEN sleutel A in (B eruit). Windows vraagt om registratie: raak A aan.")
        evidence = report.setdefault("webauthn_approver", {})
        credential, hw_approve = coupling.windows_approver(
            lambda: input("Klopt de taak en de ontvanger? Typ JA: ").strip() == "JA", evidence)

        def approve(record):
            op.say("Goedkeuring van de taak: ALLEEN sleutel A erin (trek B eruit als die erin zit). Na Enter toont het "
                   "script de taak; typ JA als die klopt en raak daarna sleutel A aan.")
            return hw_approve(record, e34.render(record))
    else:
        device = SoftwareAuthenticator(e34.RP_ID, e34.ORIGIN, "ES256")
        credential, _ = e34.register_approver(device, "ES256")

        def approve(record):
            return device.get_assertion(e34.challenge(record))
    approver_file.write_text(bytes(credential).hex())

    def keyspec(roles):
        return [f"{r}=hardware" if hardware else f"{r}={keys_dir / (r + '.json')}" for r in roles]

    def approved(srv):
        record = srv.call(op="issue", label="Grok", fields=["status"], minutes=10, purpose="Maandrapport betaalstatus")["record"]
        result = srv.call(op="submit", record=record, assertion=dict(approve(record)))
        return record, result

    # R10 and R2: a cold start from the stored files and the two keys.
    report["phase"] = "R10_R2"
    del s
    op.say("Het serverproces start opnieuw. Het vraagt per rol om de sleutel; volg de aanwijzing die het geeft.")
    srv = Server(out, 1, keyspec(ROLES), tool, approver_file)
    try:
        st = srv.start
        S["R10"] = {"server_pid": st["pid"], "operator_pid": os.getpid(), "different_process": st["pid"] != os.getpid(),
                    "argv": st["argv"], "env_added": [], "stdin_before_start": "none",
                    "roles_started": st["roles_started"], "packs_opened_with_unwrapped_secrets": st["positive_control"],
                    "key_evidence": st["key_evidence"]}
        record, sub = approved(srv)
        report["approval_record"] = record
        u1 = srv.lookup("Grok", "status", 427)
        opened = unit.count_open(tool, server / "lab", [u1["context"]])[0] if u1["context"] else []
        S["R2"] = {"approval_accepted": sub["ok"], "reason": sub["reason"], "U1": lookup_row(u1),
                   "U1_value_correct": u1["value"] == truth_values[(427, "status")],
                   "U2_packs_opened": len(opened), "U2_only_the_target": opened == [index[TARGET]], "U4": {}}
        for name, field, invoice in (("amount_427", "amount", 427), ("iban_427", "iban", 427), ("status_428", "status", 428)):
            S["R2"]["U4"][name] = lookup_row(srv.lookup("Grok", field, invoice))
        srv.call(op="reregister", label="Grok")
        S["R2"]["U4"]["status_427_to_B"] = lookup_row(srv.lookup("Grok", "status", 427))
        srv.call(op="restore", label="Grok")

        # R12: separation of functions.
        report["phase"] = "R12"
        if hardware:
            op.say("R12: ALLEEN sleutel A erin. Windows vraagt sleutel A twee keer: raak A telkens aan. Beide pogingen "
                   "horen te mislukken (een melding van Windows of een weigering is goed).")
            from dataclasses import replace
            from fido2.server import Fido2Server
            from fido2.webauthn import PublicKeyCredentialRpEntity
            from experiments.approval_binding import hardware as e34hw
            from experiments.datalense_context.hardware import UV
            # The approver's credential presented as if it were role A's key, with role A's salt, on its own
            # relying party: the key file has no entry for it, and Windows is asked for a prf it was not registered for.
            approver_key = hardware_key("approver", report.setdefault("webauthn_r12", {}), bytes(credential).hex())
            approver_key.server = Fido2Server(PublicKeyCredentialRpEntity(id=e34.RP_ID, name="VSEC approvals"),
                                              verify_origin=lambda origin: origin == e34.ORIGIN)
            approver_key.client = e34hw.windows_client()
            entry_a = dict(doc["roles"]["A"][0], credential_id=bytes(credential.credential_id).hex())
            probe = dict(doc, roles={"A": [entry_a], "B": []})
            approver_as_role = open_role(probe, "A", bytes(credential.credential_id), approver_key.prf)
            r12_record = srv.call(op="issue", label="Grok", fields=["status"], minutes=10, purpose="R12 rolregistratie")["record"]
            key = role_keys["A"]
            options, state = key.server.authenticate_begin([key.credential], user_verification=UV,
                                                           challenge=e34.challenge(r12_record))
            role_assertion = key.client.get_assertion(replace(options.public_key, hints=e34hw.HINT)).get_response(0)
        else:
            # The approver's credential (with an hmac-secret of its own) presented with role A's entry: even with the
            # entry relabelled to its credential id, its prf gives another KEK.
            approver_prf = SoftwarePrfKey()
            approver_prf.credential_id = bytes(credential.credential_id)
            entry_a = dict(doc["roles"]["A"][0], credential_id=approver_prf.credential_id.hex())
            probe = dict(doc, roles={"A": [entry_a], "B": []})
            approver_as_role = open_role(probe, "A", approver_prf.credential_id, approver_prf.prf)
            r12_record = srv.call(op="issue", label="Grok", fields=["status"], minutes=10, purpose="R12 rolregistratie")["record"]
            role_assertion = role_keys["A"].auth.get_assertion(e34.challenge(r12_record))
        r12_sub = srv.call(op="submit", record=r12_record, assertion=dict(role_assertion))
        S["R12"] = {"approver_registration_unwraps_a_role_secret": approver_as_role is not None,
                    "role_registration_approval_accepted": r12_sub["ok"], "reason": r12_sub["reason"]}
        if not hardware:
            # A software key can claim any relying party; a real key cannot. Even so the credential is not the approver's.
            r12_record = srv.call(op="issue", label="Grok", fields=["status"], minutes=10, purpose="R12 rolregistratie")["record"]
            forged = role_keys["A"].auth.get_assertion(e34.challenge(r12_record), origin=e34.ORIGIN, rp_id=e34.RP_ID)
            r12_forged = srv.call(op="submit", record=r12_record, assertion=dict(forged))
            S["R12"].update(role_registration_as_approve_rp_accepted=r12_forged["ok"], reason_as_approve_rp=r12_forged["reason"])

        # R11: the keys are removed while the roles run.
        report["phase"] = "R11"
        if hardware:
            op.say("R11: trek nu ALLE sleutels uit. Ze blijven eruit tot het script erom vraagt.")
        else:
            shutil.move(str(keys_dir), str(out / "keys-removed"))
        r11 = {"right_after_removal": lookup_row(srv.lookup("Grok", "status", 427))}
        time.sleep(WAIT_SECONDS)
        r11[f"after_{WAIT_SECONDS}_s"] = lookup_row(srv.lookup("Grok", "status", 427))
        r11["freeze_accepted"] = srv.call(op="freeze", by="A")["accepted"]
        r11["after_freeze_by_A"] = lookup_row(srv.lookup("Grok", "status", 427))
    finally:
        srv.close()
    if not hardware:
        shutil.move(str(out / "keys-removed"), str(keys_dir))

    def restarted(n, roles, prompt, note):
        op.say(prompt)
        srv = Server(out, n, roles if hardware else keyspec(roles), tool, approver_file)
        try:
            record, sub = approved(srv)
            row = srv.lookup("Grok", "status", 427)
            opened = unit.count_open(tool, server / "lab", [row["context"]])[0] if row["context"] else []
            return {"roles_started": srv.start["roles_started"], "approval_accepted": sub["ok"], "U1": lookup_row(row),
                    "packs_opened": len(opened), "note": note, "key_evidence": srv.start["key_evidence"]}
        finally:
            srv.close()

    report["phase"] = "R11_restart"
    cancel = "Annuleer in Windows de vraag naar de sleutel (er zit geen sleutel in)."
    if hardware:
        r11["restart_without_keys"] = restarted(2, ["A=hardware-absent", "B=hardware-absent"],
                                                "Alle sleutels blijven eruit. Het serverproces start opnieuw en vraagt "
                                                "per rol om een sleutel: annuleer beide keren.", cancel)
    else:
        r11["restart_without_keys"] = restarted(2, [], "", "no key given")
    S["R11"] = r11

    report["phase"] = "R5"
    if hardware:
        only_a = restarted(3, ["A=hardware", "B=hardware-absent"], "R5: alleen sleutel A. Het serverproces start "
                           "opnieuw; volg zijn aanwijzingen.", "key B absent, prompt cancelled")
        only_b = restarted(4, ["A=hardware-absent", "B=hardware"], "R5: alleen sleutel B. Het serverproces start "
                           "opnieuw; volg zijn aanwijzingen.", "key A absent, prompt cancelled")
    else:
        only_a = restarted(3, ["A"], "", "only key A given")
        only_b = restarted(4, ["B"], "", "only key B given")
    S["R5"] = {"only_A": only_a, "only_B": only_b}
    if hardware:
        report["phase"] = "R8"
        S["R8"] = restarted(5, ["A=hardware", "B=hardware-cancel"], "R8: het serverproces start opnieuw; de vraag "
                            "voor rol B annuleer je BEWUST.", "key B present, prompt cancelled on purpose")

    # R3: a copy of everything except the keys.
    report["phase"] = "R3"
    copy_dir = out / "copy-without-keys"
    copy_dir.mkdir()
    for p in sorted(out.iterdir()):
        if p.name in ("keys", "build", "copy-without-keys", "stdout.json"):
            continue
        (shutil.copytree if p.is_dir() else shutil.copy2)(p, copy_dir / p.name)
    hits = unit.search([copy_dir], needles)
    candidates = collect_candidates(copy_dir)
    observed = json.loads(subprocess.run(["dotnet", str(tool), "observe", str(copy_dir / "server" / "lab")],
                                         capture_output=True, text=True, timeout=1800).stdout)
    tried = [c for c in candidates if len(c) == 28] + [c[:28] for c in candidates if len(c) == 32]
    opened = {x for o in unit.count_open(tool, copy_dir / "server" / "lab", tried) for x in o} if tried else set()
    truth_hashes = {hashlib.sha256(v).digest() for v in needles.values() if len(v) in (28, 32)}
    S["R3"] = {"files": sum(1 for p in copy_dir.rglob("*") if p.is_file()),
               "candidates_28_or_32_bytes": len(candidates),
               "candidates_equal_to_a_secret_or_context": sum(hashlib.sha256(c).digest() in truth_hashes for c in candidates),
               "truth_forms_found": hits, "candidates_tried_as_context": len(tried), "packs_opened": len(opened),
               "observer_tool": {k: observed[k] for k in ("packs", "candidates_tried", "candidates_that_open_something",
                                                          "most_packs_opened")}}
    shutil.rmtree(copy_dir)

    # R9: everything written or received.
    report["phase"] = "R9"
    written = [p for p in sorted(out.iterdir()) if p.name not in ("keys", "build")]
    S["R9"] = {"files_searched": sum(1 for root in written for p in (root.rglob("*") if root.is_dir() else [root])
                                     if p.is_file()), "hits": unit.search(written, needles)}
    report["phase"] = "complete"

    u = S
    exp = {
        "R1 no secret, prf output, KEK or context on disk; positive control 96 of 96":
            not u["R1"]["hits"] and u["R1"]["positive_control_packs_opened"] == 96,
        "R2 approval accepted, 2 shares, right status; 1 of 96 opens; four refusals with 0 shares and 0 bytes":
            u["R2"]["approval_accepted"] and u["R2"]["U1"]["shares"] == 2 and u["R2"]["U1_value_correct"]
            and u["R2"]["U2_packs_opened"] == 1 and u["R2"]["U2_only_the_target"]
            and all(v["shares"] == 0 and v["pack_bytes"] == 0 and not v["value_present"] for v in u["R2"]["U4"].values()),
        "R3 no candidate equals a secret or context; 0 of 96 open":
            u["R3"]["candidates_equal_to_a_secret_or_context"] == 0 and not u["R3"]["truth_forms_found"]
            and u["R3"]["packs_opened"] == 0 and u["R3"]["observer_tool"]["packs"] == 96
            and u["R3"]["observer_tool"]["most_packs_opened"] == 0,
        "R4 wrong key or moved entry: 0 unwrapped": u["R4"]["unwrapped"] == 0,
        "R5 only the role with its key starts; U1 0 shares, 0 bytes, 0 of 96":
            all(u["R5"][k]["roles_started"] == want and u["R5"][k]["U1"]["shares"] == 0
                and u["R5"][k]["U1"]["pack_bytes"] == 0 and u["R5"][k]["packs_opened"] == 0
                for k, want in (("only_A", {"A": True, "B": False}), ("only_B", {"A": False, "B": True}))),
        "R6 each changed field: 0 unwrapped": u["R6"]["unwrapped"] == 0 and len(u["R6"]["cases"]) == 5,
        "R9 nothing written or received holds a secret, prf output, KEK or context": not u["R9"]["hits"],
        "R10 another process, given only paths, opens 96 of 96 with the unwrapped secrets":
            u["R10"]["different_process"] and u["R10"]["roles_started"] == {"A": True, "B": True}
            and u["R10"]["packs_opened_with_unwrapped_secrets"] == 96,
        "R11 still released after removal and after 60 s; 0 shares after a freeze; no role after a restart without keys":
            u["R11"]["right_after_removal"]["shares"] == 2 and u["R11"][f"after_{WAIT_SECONDS}_s"]["shares"] == 2
            and all(u["R11"]["freeze_accepted"]) and u["R11"]["after_freeze_by_A"]["shares"] == 0
            and u["R11"]["restart_without_keys"]["roles_started"] == {"A": False, "B": False}
            and u["R11"]["restart_without_keys"]["U1"]["shares"] == 0
            and u["R11"]["restart_without_keys"]["packs_opened"] == 0,
        "R12 the approver's registration unwraps no role secret; a role registration does not approve a task":
            not u["R12"]["approver_registration_unwraps_a_role_secret"] and not u["R12"]["role_registration_approval_accepted"]
            and not u["R12"].get("role_registration_as_approve_rp_accepted", False),
    }
    if hardware:
        exp["R8 a cancelled prompt for B: role B does not start, U1 0 shares"] = (
            u["R8"]["roles_started"] == {"A": True, "B": False} and u["R8"]["U1"]["shares"] == 0)
    else:
        exp["R7 the backup key for role A gives the same s_A"] = u["R7"]["backup_opens_role_A"] and u["R7"]["same_secret"]
    report.update(expectations=exp, expectations_met=sum(bool(v) for v in exp.values()), expectations_total=len(exp),
                  passed=all(exp.values()))
    report["deviations"].append("The unit index (which opaque folder is which invoice and field) has to survive a "
                                "restart; it is stored encrypted under both role secrets (index.bin), which the "
                                "protocol did not mention.")
    shutil.rmtree(out / "build", ignore_errors=True)
    return report


def collect_candidates(root: Path) -> set[bytes]:
    """Every 28- or 32-byte value in the copy as a separate hex or base64 token (the raw forms are covered by the
    exact search against the truth)."""
    import base64
    import re
    found = set()
    hex_token = re.compile(rb"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{56}|[0-9A-Fa-f]{64})(?![0-9A-Fa-f])")
    b64_token = re.compile(rb"(?<![A-Za-z0-9+/=])(?:[A-Za-z0-9+/]{38}==|[A-Za-z0-9+/]{43}=)(?![A-Za-z0-9+/=])")
    for p in root.rglob("*"):
        if not p.is_file():
            continue
        data = p.read_bytes()
        for m in hex_token.finditer(data):
            found.add(bytes.fromhex(m.group().decode()))
        for m in b64_token.finditer(data):
            try:
                v = base64.b64decode(m.group(), validate=True)
            except ValueError:
                continue
            if len(v) in (28, 32):
                found.add(v)
    return found


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] == "serve":
        return serve(argv[1:])
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--software", action="store_true", help="software keys and a software approver")
    a = p.parse_args(argv)
    if a.out.resolve().is_relative_to(acc.ROOT.resolve()):
        p.error("--out must be outside the checkout")
    arm = "software" if a.software else "hardware"
    out = a.out / arm / (dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ-") + uuid.uuid4().hex[:8])
    out.mkdir(parents=True)
    report = {"run_id": out.name, "passed": False}
    try:
        experiment(out, not a.software, report)
    except (Exception, KeyboardInterrupt) as error:
        report["error"] = f"{type(error).__name__}: {error}"
    (out / "stdout.json").write_text(json.dumps(report, indent=1, ensure_ascii=False, default=str))
    print(json.dumps({k: report.get(k) for k in ("run_id", "expectations", "passed", "error", "phase")}, indent=1,
                     ensure_ascii=False))
    print(out)
    return 0 if report.get("passed") else 1


if __name__ == "__main__":
    sys.exit(main())
