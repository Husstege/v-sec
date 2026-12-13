"""Per-unit release (docs/UNIT_RELEASE_PROTOCOL.md): for a task only the one pack opens, the other 95 stay closed.

  python -B -m experiments.product_key.unit_release --out <folder outside the checkout>

Every invoice pack has its own 28-byte context, split over the two roles of E15, E34 and E42:
C_u = HKDF(prf(s_A, u) xor prf(s_B, u), info = u)[:28], the same derivation as the unit key with which the E34 broker
releases. There is no storage context for the invoice packs. For an approved task both roles release their share for
that one unit to the approved recipient, and the broker hands over the files of that one pack, encrypted as they lie
on the stick; only the recipient puts the context together, in memory, and reads the pack. The app side (the stick and
its packs) never holds a context or a role secret.
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import json
import platform
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import uuid
from http.client import HTTPConnection
from http.server import HTTPServer
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from experiments.approval_binding import run as e34
from experiments.approval_binding.authenticator import SoftwareAuthenticator
from experiments.datalense_copy import sealed_manifest
from experiments.k9_vault import run as k9
from experiments.product_key import acceptance as acc
from experiments.product_key import coupling
from experiments.vlm_gate import run as gate

vsec_broker, wire = e34.vsec_broker, e34.wire
PROTOCOL = "docs/UNIT_RELEASE_PROTOCOL.md"
LAB_VALUE = "E0D55EA5749C19B0E9DC0164CFBC6B0E628D4A47E4A9BE2200000000"


def xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b, strict=True))


def unit_context(s_a: bytes, s_b: bytes, name: str) -> bytes:
    return gate.hkdf(xor(gate.prf(s_a, name), gate.prf(s_b, name)), name.encode())[:28]


def provision(lab: Path, cells, media_tool: Path, s_a: bytes, s_b: bytes) -> dict:
    """The packs, one context per unit, through the patched media tool (context on standard input, sealed manifest,
    opaque folder names). Returns the index unit name -> folder, which only the broker side keeps."""
    lab.mkdir(parents=True)
    index = {}
    with tempfile.TemporaryDirectory(prefix="vsec-units-") as tmp:
        for c in cells:
            name = gate.unit_name(vsec_broker.FIELDS[c["field"]], c["invoice"])
            src = Path(tmp) / f"invoice_{c['invoice']}_{c['field']}.csv"
            src.write_text(f"invoice,field,value\n{c['invoice']},{c['field']},{c['value']}\n")
            folder = "vsec_" + secrets.token_hex(8)
            r = subprocess.run(["dotnet", str(media_tool), "pack-fast-v12", str(src), str(lab / folder), "--hardware-context-stdin",
                                "--seal-manifest", "--chunk-kb", "256"], input=unit_context(s_a, s_b, name).hex() + "\n",
                               capture_output=True, text=True, timeout=120)
            src.unlink()
            if r.returncode != 0:
                raise RuntimeError("media tool failed")
            index[name] = folder
    return index


class UnitBroker(e34.ApprovalBroker):
    """E34's approval broker with the E42 repairs; its roles hold s_A and s_B and release shares for one unit. A release
    hands over the files of that one pack instead of a ciphertext held by the broker."""

    def __init__(self, repo, creds, output, port, credential, clock, s_a, s_b, lab: Path, index: dict):
        super().__init__(repo, creds, output, port, credential, clock)
        self.vault.s_a, self.vault.s_b, self.vault.blobs = s_a, s_b, {}
        self.lab, self.index = lab, index
        self.invoices = {int(name.split("/")[1]) for name in index}

    def handle(self, msg):
        with self.lock:
            body = msg["body"]
            if set(msg) != {"body", "signature"} or set(body) != {"key", "invoice", "epoch", "field", "nonce"}:
                raise ValueError("schema")
            client, dest = self.registry[body["key"]]
            wire.Ed25519PublicKey.from_public_bytes(bytes.fromhex(body["key"])).verify(
                bytes.fromhex(msg["signature"]), wire.canonical(body))
            if (body["epoch"] != self.epoch or type(body["invoice"]) is not int or body["invoice"] not in self.invoices
                    or body["field"] not in vsec_broker.FIELDS or uuid.UUID(hex=body["nonce"]).hex != body["nonce"]
                    or body["nonce"] in self.seen):
                raise ValueError("invalid or duplicate request")
            self.seen.add(body["nonce"])
            g = self.gate
            req = dict(subject=client, region=vsec_broker.FIELDS[body["field"]], unit=body["invoice"],
                       version=g.MANIFEST_VERSION, not_after=g.NOW + 60, nonce=body["nonce"])
            a, b = self.hosts
            da = a.prepare(req, dest) or (None, None)
            db = b.prepare(req, dest) or (None, None)
            releases = [a.release(req, dest, *db), b.release(req, dest, *da)]
            result = dict(request_hash=hashlib.sha256(wire.canonical(msg)).hexdigest(), result="denied")
            pack_bytes = 0
            if all(releases):
                name = g.unit_name(req["region"], req["unit"])
                if any(r[0] != name for r in releases):
                    raise RuntimeError("unit mismatch")
                folder = self.lab / self.index[name]
                files = {p.relative_to(folder).as_posix(): base64.b64encode(p.read_bytes()).decode()
                         for p in sorted(folder.rglob("*")) if p.is_file()}
                pack_bytes = sum(len(base64.b64decode(v)) for v in files.values())
                # The folder name goes along: the sealed manifest is bound to it (E42, A6); it is opaque.
                result.update(result="released", unit=name, pack=files, pack_id=self.index[name],
                              shares=[{k: v.hex() for k, v in r[1].items()} for r in releases])
            self.log("lookup", dict(client=client, request=msg, result=result["result"], pack_bytes=pack_bytes,
                                    shares=sum(r is not None for r in releases)))
            return {"body": result, "signature": self.signer.sign(wire.canonical(result)).hex()}


class Recipient:
    """The approved recipient's side: opens the shares with its own key, puts the context together in memory and reads
    the pack with the patched reader (the context goes to the reader on standard input)."""

    def __init__(self, cfg, tool: Path, received: Path):
        self.cfg, self.tool, self.received = cfg, tool, received
        self.last_shares = []

    def open(self, body, n):
        private = X25519PrivateKey.from_private_bytes(bytes.fromhex(self.cfg["receiving"]))
        name = body["unit"].encode()
        shares = []
        for share in body["shares"]:
            eph = X25519PublicKey.from_public_bytes(bytes.fromhex(share["eph"]))
            aes = AESGCM(wire.kdf(private.exchange(eph), b"vsec-release"))
            shares.append(aes.decrypt(bytes.fromhex(share["nonce"]), bytes.fromhex(share["ct"]), bytes.fromhex(share["ad"])))
        self.last_shares = shares
        context = wire.kdf(xor(*shares), name)[:28]
        pack = self.received / f"pack-{n:02d}" / body["pack_id"]
        for rel, b64 in body["pack"].items():
            (pack / rel).parent.mkdir(parents=True, exist_ok=True)
            (pack / rel).write_bytes(base64.b64decode(b64))
        r = subprocess.run(["dotnet", str(self.tool), "read-pack", str(pack)], input=context.hex() + "\n",
                           capture_output=True, text=True, timeout=120)
        rows = json.loads(r.stdout) if r.returncode == 0 else []
        return context, rows


class UnitWorld:
    def __init__(self, work: Path, credential, clock, s_a, s_b, lab, index, tool):
        self.work = work
        self.creds = Path(tempfile.mkdtemp(prefix="creds-", dir=work))
        self.audit = work / "broker-audit.jsonl"
        self.received = work / "received"
        self.received.mkdir()
        self.http = HTTPServer(("127.0.0.1", 0), vsec_broker.Handler)
        self.broker = self.http.broker = UnitBroker(e34.ROOT, self.creds, self.audit, self.http.server_port,
                                                    bytes(credential), clock, s_a, s_b, lab, index)
        threading.Thread(target=self.http.serve_forever, daemon=True).start()
        self.cfg = {c: json.loads((self.creds / f"{c}.json").read_bytes()) for c in k9.CLIENTS}
        self.tool, self.count = tool, 0

    def close(self):
        self.http.shutdown()
        self.http.server_close()
        shutil.rmtree(self.creds, ignore_errors=True)

    def events(self):
        return [json.loads(line)["event"] for line in self.audit.read_bytes().splitlines()]

    def lookup(self, client, field, invoice, cfg=None):
        msg = coupling.signed_request(self.cfg[client], field, invoice)
        conn = HTTPConnection("127.0.0.1", self.http.server_port, timeout=10)
        try:
            conn.request("POST", "/lookup", wire.canonical(msg), {"Content-Type": "application/json"})
            response = conn.getresponse()
            raw = response.read()
        finally:
            conn.close()
        self.count += 1
        (self.received / f"response-{self.count:02d}.bin").write_bytes(raw)
        event = [e for e in self.events() if e["kind"] == "lookup"][-1]
        row = dict(client=client, field=field, invoice=invoice, result=event["result"], shares=event["shares"],
                   pack_bytes=event["pack_bytes"], value=None, context=None)
        body = json.loads(raw)["body"] if response.status == 200 else {}
        if body.get("result") == "released":
            recipient = Recipient(cfg or self.cfg[client], self.tool, self.received)
            try:
                context, rows = recipient.open(body, self.count)
            except Exception:
                context, rows = None, []
            row.update(value=rows[0]["value"] if rows else None, context=context, shares_raw=recipient.last_shares)
        return row


def count_open(tool: Path, lab: Path, contexts: list[bytes]) -> list[list[str]]:
    r = subprocess.run(["dotnet", str(tool), "count-open", str(lab)], input="".join(c.hex() + "\n" for c in contexts),
                       capture_output=True, text=True, timeout=1800)
    return [json.loads(line) for line in r.stdout.splitlines()]


def search(paths, needles: dict[str, bytes]) -> dict[str, list[str]]:
    hits = {}
    forms = {}
    for name, value in needles.items():
        forms[name] = [value, value.hex().encode(), value.hex().upper().encode(), base64.b64encode(value)]
    for root in paths:
        for p in (sorted(Path(root).rglob("*")) if Path(root).is_dir() else [Path(root)]):
            if not p.is_file():
                continue
            data = p.read_bytes()
            for name, fs in forms.items():
                if any(f in data for f in fs):
                    hits.setdefault(str(p), []).append(name)
    return hits


def experiment(out: Path) -> dict:
    report = dict(run_id=out.name, protocol=PROTOCOL, git_commit=acc.git("rev-parse", "HEAD"),
                  git_dirty=bool(acc.git("status", "--porcelain", "--untracked-files=all")), python=platform.python_version(),
                  sources={p: acc.sha(acc.ROOT / p) for p in (
                      "experiments/product_key/unit_release.py", "experiments/product_key/tool/Program.cs",
                      "experiments/product_key/coupling.py", "experiments/approval_binding/run.py",
                      "experiments/k9_vault/vsec_direct/broker.py", "experiments/vlm_gate/cosign.py", PROTOCOL,
                      "vsec-core-fixes/product-key/src/VSEC_APPS/VSEC-DATALENCE/VsecIndexPackReader.cs",
                      "vsec-core-fixes/product-key/src/Mother_ui3_v3_H1D/tools_src/Vsec.MediaChunkPack/Program.cs")},
                  situations={}, deviations=[])
    built = acc.build(out / "build")
    tool, media = built["tool"], built["media"]
    cells = sealed_manifest.cells()
    (out / "cells.json").write_text(json.dumps(cells))
    truth = {(c["invoice"], c["field"]): c["value"] for c in cells}
    s_a, s_b = secrets.token_bytes(32), secrets.token_bytes(32)
    stick = out / "stick"
    lab = stick / "DataLens" / "runtime" / "lab"
    index = provision(lab, cells, media, s_a, s_b)
    contexts = {name: unit_context(s_a, s_b, name) for name in index}
    target = gate.unit_name(vsec_broker.FIELDS["status"], 427)

    device = SoftwareAuthenticator(e34.RP_ID, e34.ORIGIN, "ES256")
    credential, _ = e34.register_approver(device, "ES256")
    work = out / "broker"
    work.mkdir()
    world = UnitWorld(work, credential, e34.Clock(), s_a, s_b, lab, index, tool)
    S = report["situations"]
    try:
        record = world.broker.issue("Grok", ["status"], 10, "Maandrapport betaalstatus")
        ok, reason = world.broker.submit(record, device.get_assertion(e34.challenge(record)))
        u1 = world.lookup("Grok", "status", 427)
        S["U1"] = {"approval_accepted": ok, "reason": reason, "shares": u1["shares"], "pack_bytes": u1["pack_bytes"],
                   "value_correct": u1["value"] == truth[(427, "status")], "pack_files": len(list((world.received / "pack-01").rglob("*.blob")))}
        report["deviations"].append("The broker also sends the folder name of the pack: the sealed manifest is bound to "
                                    "it (E42, A6), so the recipient stores the pack under that opaque name.")
        opened = count_open(tool, lab, [u1["context"]])[0] if u1["context"] else []
        S["U2"] = {"packs_opened": len(opened), "only_the_target": opened == [index[target]]}
        share_contexts = []
        for share in u1.get("shares_raw", []):
            share_contexts += [share[:28], wire.kdf(share, target.encode())[:28]]
        S["U3"] = {"contexts_tried": len(share_contexts),
                   "packs_opened": len({p for o in count_open(tool, lab, share_contexts) for p in o})}
        outside = {"amount_427": world.lookup("Grok", "amount", 427), "iban_427": world.lookup("Grok", "iban", 427),
                   "status_428": world.lookup("Grok", "status", 428)}
        key = world.broker.label_key("Grok")
        world.broker.registry[key] = ("Grok", wire.public_der(X25519PrivateKey.generate()))
        outside["status_427_to_B"] = world.lookup("Grok", "status", 427)
        S["U4"] = {k: {"shares": v["shares"], "pack_bytes": v["pack_bytes"], "value": v["value"]} for k, v in outside.items()}
    finally:
        world.close()

    copy = out / "copy-of-packs"
    shutil.copytree(lab, copy)
    obs = json.loads(subprocess.run(["dotnet", str(tool), "observe", str(copy)], capture_output=True, text=True, timeout=1800).stdout)
    S["U5"] = {k: obs[k] for k in ("packs", "candidates_in_copy", "candidates_tried", "candidates_that_open_something", "most_packs_opened")}
    one_a = [gate.hkdf(gate.prf(s_a, n), n.encode())[:28] for n in index]
    one_b = [gate.hkdf(gate.prf(s_b, n), n.encode())[:28] for n in index]
    S["U6"] = {"role_A_only": len({p for o in count_open(tool, lab, one_a) for p in o}),
               "role_B_only": len({p for o in count_open(tool, lab, one_b) for p in o}),
               "both_roles_control": len({p for o in count_open(tool, lab, list(contexts.values())) for p in o})}
    hits = search([world.received, world.audit], {name: c for name, c in contexts.items()})
    S["U7"] = {"files_searched": sum(1 for p in world.received.rglob("*") if p.is_file()) + 1, "hits": hits}

    u = S
    exp = {
        "U1 approval accepted, 2 shares, A reads the right status": u["U1"]["approval_accepted"] and u["U1"]["shares"] == 2 and u["U1"]["value_correct"],
        "U2 exactly 1 of 96 packs opens, the status of 427": u["U2"]["packs_opened"] == 1 and u["U2"]["only_the_target"],
        "U3 each single share: 0 of 96": u["U3"]["contexts_tried"] == 4 and u["U3"]["packs_opened"] == 0,
        "U4 amount, iban, invoice 428, recipient B: 0 shares, 0 bytes, no pack": all(
            v["shares"] == 0 and v["pack_bytes"] == 0 and v["value"] is None for v in u["U4"].values()),
        "U5 copy of the packs: nothing opens, 0 of 96": u["U5"]["packs"] == 96 and u["U5"]["candidates_that_open_something"] == 0
            and u["U5"]["most_packs_opened"] == 0,
        "U6 one role secret: 0 of 96; both (control): 96 of 96": u["U6"]["role_A_only"] == 0 and u["U6"]["role_B_only"] == 0
            and u["U6"]["both_roles_control"] == 96,
        "U7 no context in anything exchanged": not u["U7"]["hits"],
    }
    report.update(expectations=exp, expectations_met=sum(exp.values()), expectations_total=len(exp),
                  passed=all(exp.values()))
    shutil.rmtree(copy)
    shutil.rmtree(out / "build", ignore_errors=True)
    return report


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--out", type=Path, required=True)
    a = p.parse_args(argv)
    if a.out.resolve().is_relative_to(acc.ROOT.resolve()):
        p.error("--out must be outside the checkout")
    out = a.out / (dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ-") + uuid.uuid4().hex[:8])
    out.mkdir(parents=True)
    try:
        report = experiment(out)
    except Exception as error:
        report = {"run_id": out.name, "error": f"{type(error).__name__}: {error}", "passed": False}
    (out / "stdout.json").write_text(json.dumps(report, indent=1, ensure_ascii=False, default=str))
    print(json.dumps({k: report.get(k) for k in ("run_id", "expectations", "passed", "error")}, indent=1))
    return 0 if report.get("passed") else 1


if __name__ == "__main__":
    sys.exit(main())
