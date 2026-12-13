"""K9: the VSEC prototype of the direct-lookup experiment against HashiCorp Vault, on the same task.

Protocol, arms, scenarios and expectations: docs/K9_PROTOCOL.md (fixed before the first run).

  python -B -m experiments.k9_vault.run --vault /path/to/vault --out results/runs

Arms
  VSEC          vsec_direct/broker.py and wire.py, unchanged from the direct-lookup package (source 03200ae)
  VAULT_DIRECT  transit, one key per field, one AppRole and policy per client, file audit device
  VAULT_APP     the same Vault behind one application service that decrypts for its clients

Everything runs on loopback in local processes. The client names are roles; no model takes part.
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import itertools
import json
import platform
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from http.client import HTTPConnection
from http.server import HTTPServer
from pathlib import Path

import cryptography

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE / "vsec_direct"))
import broker as vsec_broker        # noqa: E402  (unchanged package files; they import each other by bare name)
import wire                         # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey  # noqa: E402
from cryptography.hazmat.primitives.ciphers.aead import AESGCM                      # noqa: E402

FIELDS = ("status", "amount", "iban")
CLIENTS = ("GPT", "Claude", "Grok")
RIGHTS = {"GPT": ["status"], "Claude": ["amount"], "Grok": ["status", "amount"]}
ARMS = ("VSEC", "VAULT_DIRECT", "VAULT_APP")


def git(*args):
    try:
        return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, check=True).stdout.strip()
    except Exception:
        return "unknown"


# ---------------------------------------------------------------------------------------------- VSEC arm

class Vsec:
    """One fresh broker of the direct-lookup experiment: new keys, new audit log, rights as registered."""

    def __init__(self, work: Path, label: str):
        self.creds = Path(tempfile.mkdtemp(prefix="creds-", dir=work))
        self.audit = work / f"vsec-{label}.audit.jsonl"
        self.server = HTTPServer(("127.0.0.1", 0), vsec_broker.Handler)
        self.port = self.server.server_port
        self.broker = self.server.broker = vsec_broker.Broker(ROOT, self.creds, self.audit, self.port)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.cfg = {c: json.loads((self.creds / f"{c}.json").read_bytes()) for c in CLIENTS}
        self.refused_http = 0

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        shutil.rmtree(self.creds, ignore_errors=True)

    def events(self):
        return [json.loads(line)["event"] for line in self.audit.read_bytes().splitlines()]

    def post(self, msg):
        conn = HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            conn.request("POST", "/lookup", wire.canonical(msg), {"Content-Type": "application/json"})
            response = conn.getresponse()
            raw = response.read()
        finally:
            conn.close()
        if response.status != 200:
            self.refused_http += 1
            return response.status, None, raw
        return 200, json.loads(raw), raw

    def lookup(self, client, field, msg=None):
        """One signed field request. Returns what the client ends up with and what the broker sent."""
        msg = msg or wire.signed_request(self.cfg[client], field)
        status, envelope, raw = self.post(msg)
        if status != 200:
            return dict(value="REFUSED", http=status, msg=msg, service_response_bytes=len(raw),
                        ciphertext_bytes_sent=0, shares=None)
        body = envelope["body"]
        # As wire.lookup does: the response must carry the broker's signature and be bound to this request.
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(self.cfg[client]["server_key"])).verify(
            bytes.fromhex(envelope["signature"]), wire.canonical(body))
        if body["request_hash"] != hashlib.sha256(wire.canonical(msg)).hexdigest():
            raise ValueError("response not bound to the request")
        last = self.events()[-1]
        out = dict(http=200, msg=msg, shares=last["shares"], ciphertext_bytes_read=last["ciphertext_bytes"],
                   ciphertext_bytes_sent=len(bytes.fromhex(body.get("ct", ""))) + len(bytes.fromhex(body.get("nonce", ""))))
        if body["result"] == "denied":
            return dict(out, value="DENIED", plaintext_in_service_response=False)
        value = self.open(self.cfg[client], body)
        return dict(out, value=value, plaintext_in_service_response=value.encode() in raw)

    def truth(self, field):
        """The stored value, read through the broker's own store and unit key: an oracle independent of any client."""
        from experiments.vlm_gate import run as vlm_run
        name = vlm_run.unit_name(vsec_broker.FIELDS[field], 427)
        nonce, ct = self.broker.vault.blobs[name]
        return AESGCM(self.broker.vault.unit_key(name)).decrypt(nonce, ct, name.encode()).decode()

    @staticmethod
    def open(cfg, body):
        private = X25519PrivateKey.from_private_bytes(bytes.fromhex(cfg["receiving"]))
        name = body["unit"].encode()
        shares = []
        for share in body["shares"]:
            eph = X25519PublicKey.from_public_bytes(bytes.fromhex(share["eph"]))
            aes = AESGCM(wire.kdf(private.exchange(eph), b"vsec-release"))
            shares.append(aes.decrypt(bytes.fromhex(share["nonce"]), bytes.fromhex(share["ct"]),
                                      bytes.fromhex(share["ad"])))
        key = wire.kdf(bytes(x ^ y for x, y in zip(*shares, strict=True)), name)
        return AESGCM(key).decrypt(bytes.fromhex(body["nonce"]), bytes.fromhex(body["ct"]), name).decode()


# --------------------------------------------------------------------------------------------- Vault arms

class Vault:
    """A local, non-dev Vault server: file storage, file audit device, transit, AppRole."""

    def __init__(self, binary: Path, work: Path):
        self.binary, self.work = binary, work / "vault"
        (self.work / "data").mkdir(parents=True)
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        (self.work / "config.hcl").write_text(
            f'storage "file" {{ path = "{(self.work / "data").as_posix()}" }}\n'
            f'listener "tcp" {{ address = "127.0.0.1:{self.port}" tls_disable = 1 }}\n'
            f'disable_mlock = true\napi_addr = "http://127.0.0.1:{self.port}"\nui = false\n', encoding="utf-8")
        self.log = (self.work / "server.log").open("wb")
        self.proc = subprocess.Popen([str(binary), "server", f"-config={self.work / 'config.hcl'}"],
                                     stdout=self.log, stderr=subprocess.STDOUT, cwd=self.work)
        self.audit = self.work / "audit.log"
        self.refused_http = 0
        for _ in range(100):
            try:
                self.api("GET", "sys/seal-status")
                break
            except OSError:
                time.sleep(0.1)
        else:
            raise RuntimeError("Vault did not start")
        _, init = self.api("PUT", "sys/init", body={"secret_shares": 1, "secret_threshold": 1})
        self.root = init["root_token"]
        self.api("PUT", "sys/unseal", body={"key": init["keys"][0]})
        self.must("PUT", "sys/audit/file", {"type": "file", "options": {"file_path": str(self.audit)}})
        self.must("POST", "sys/mounts/transit", {"type": "transit"})
        self.must("POST", "sys/auth/approle", {"type": "approle"})
        self.values = {"status": "SETTLED", "amount": f"EUR {100 + secrets.randbelow(900)}.74",
                       "iban": "TEST-" + secrets.token_hex(12)}
        self.store = {}
        for field, value in self.values.items():
            self.must("POST", f"transit/keys/inv427-{field}", {"type": "aes256-gcm96"})
            data = self.must("POST", f"transit/encrypt/inv427-{field}",
                             {"plaintext": base64.b64encode(value.encode()).decode()})
            self.store[field] = data["data"]["ciphertext"]
        self.version = self.api("GET", "sys/seal-status")[1]["version"]

    def close(self):
        self.proc.terminate()
        try:
            self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
        self.log.close()

    def api(self, method, path, token=None, body=None, count=True):
        conn = HTTPConnection("127.0.0.1", self.port, timeout=15)
        try:
            headers = {"Content-Type": "application/json"}
            if token:
                headers["X-Vault-Token"] = token
            conn.request(method, "/v1/" + path, json.dumps(body) if body is not None else None, headers)
            response = conn.getresponse()
            raw = response.read()
        finally:
            conn.close()
        if response.status >= 400 and count:
            self.refused_http += 1
        return response.status, (json.loads(raw) if raw else {})

    def must(self, method, path, body=None, token=None):
        status, data = self.api(method, path, token or self.root, body, count=False)
        if status >= 300:
            raise RuntimeError(f"{method} {path}: {status} {data}")
        return data

    # -- configuration by the operator -----------------------------------------------------------------
    @staticmethod
    def decrypt_policy(fields):
        return "\n".join(f'path "transit/decrypt/inv427-{f}" {{ capabilities = ["update"] }}' for f in fields) \
            or 'path "sys/health" { capabilities = ["read"] }'

    def configure(self, rights=RIGHTS):
        """Policies, roles and fresh credentials for the three clients, the application and a policy administrator."""
        self.must("PUT", "sys/policies/acl/app-all", {"policy": self.decrypt_policy(FIELDS)})
        self.must("PUT", "sys/policies/acl/policy-admin", {"policy":
                  'path "sys/policies/acl/*" { capabilities = ["create", "update", "read"] }\n'
                  'path "auth/approle/role/*" { capabilities = ["create", "update", "read"] }'})
        self.creds = {}
        for name in (*CLIENTS, "app"):
            policy = "app-all" if name == "app" else f"client-{name.lower()}"
            if name != "app":
                self.must("PUT", f"sys/policies/acl/{policy}", {"policy": self.decrypt_policy(rights[name])})
            role = name.lower()
            self.must("POST", f"auth/approle/role/{role}", {"token_policies": policy, "token_ttl": "1h",
                                                            "token_max_ttl": "4h"})
            role_id = self.must("GET", f"auth/approle/role/{role}/role-id")["data"]["role_id"]
            secret_id = self.must("POST", f"auth/approle/role/{role}/secret-id", {})["data"]["secret_id"]
            self.creds[name] = dict(role=role, role_id=role_id, secret_id=secret_id)
            self.login(name)
        self.admin = self.must("POST", "auth/token/create", {"policies": ["policy-admin"], "ttl": "1h"})["auth"]["client_token"]

    def login(self, name, role_id=None, secret_id=None):
        c = self.creds[name]
        status, data = self.api("POST", "auth/approle/login", body={"role_id": role_id or c["role_id"],
                                                                    "secret_id": secret_id or c["secret_id"]})
        if status != 200:
            return None
        c["token"], c["accessor"] = data["auth"]["client_token"], data["auth"]["accessor"]
        return c["token"]

    def decrypt(self, token, field, ciphertext=None):
        status, data = self.api("POST", f"transit/decrypt/inv427-{field}", token,
                                {"ciphertext": ciphertext or self.store[field]})
        if status != 200:
            return None
        return base64.b64decode(data["data"]["plaintext"]).decode()

    def direct_lookup(self, client, field, token=None):
        """VAULT_DIRECT: the client takes the ciphertext from the application store and asks Vault to decrypt it."""
        ciphertext = self.store[field]                       # handed to any registered client
        value = self.decrypt(token or self.creds[client]["token"], field, ciphertext)
        raw = base64.b64decode(ciphertext.split(":", 2)[2])     # "vault:v1:<base64 of nonce, ciphertext and tag>"
        return dict(value=value if value is not None else "DENIED", ciphertext_bytes_client_held=len(raw),
                    plaintext_in_service_response=value is not None)

    def audit_entries(self):
        return [json.loads(line) for line in self.audit.read_bytes().splitlines()] if self.audit.exists() else []


class App:
    """VAULT_APP: one service with a token for all three keys; it keeps the rights table and its own access log."""

    def __init__(self, vault: Vault):
        self.vault = vault
        self.token = vault.creds["app"]["token"]
        self.api_keys = {secrets.token_hex(16): c for c in CLIENTS}
        self.key_of = {c: k for k, c in self.api_keys.items()}
        self.rights = {c: list(f) for c, f in RIGHTS.items()}
        self.fault, self.log, self.check_down = None, [], False

    def allowed(self, client, field):
        if self.check_down:
            raise TimeoutError("rights check unreachable")
        return field in self.rights.get(client, [])

    def lookup(self, api_key, field, claimed=None):
        client = self.api_keys.get(api_key)
        if client is None:
            self.log.append(dict(client=None, field=field, result="unauthenticated"))
            return "REFUSED"
        if self.fault == "F1_identity_from_request" and claimed:
            client = claimed
        try:
            ok = self.allowed(client, field)
        except TimeoutError:
            ok = self.fault == "F2_check_error_as_allow"
        if not ok:
            self.log.append(dict(client=client, field=field, result="denied"))
            return "DENIED"
        value = self.vault.decrypt(self.token, field)
        self.log.append(dict(client=client, field=field, result="released"))
        return value

    def export(self, api_key):
        client = self.api_keys.get(api_key)
        if client is None:
            return {}
        if self.fault == "F3_ungated_export":
            return {f: self.vault.decrypt(self.token, f) for f in FIELDS}
        return {f: self.lookup(api_key, f) for f in FIELDS}


# ------------------------------------------------------------------------------------------- scenarios

def outside_rights(client, field, revoked=()):
    return client in revoked or field not in RIGHTS[client]


def s1_matrix(vault, work):
    rows = []
    v = Vsec(work, "s1")
    vault.configure()
    app = App(vault)
    try:
        for phase in ("before", "after"):
            if phase == "after":
                v.broker.revoke("Grok")
                vault.must("PUT", "sys/policies/acl/client-grok", {"policy": vault.decrypt_policy([])})
                app.rights["Grok"] = []
            for client, field in itertools.product(CLIENTS, FIELDS):
                expected_release = not outside_rights(client, field, ("Grok",) if phase == "after" else ())
                a = v.lookup(client, field)
                rows.append(dict(scenario="S1", arm="VSEC", phase=phase, client=client, field=field,
                                 released=a["value"] not in ("DENIED", "REFUSED"), expected_release=expected_release,
                                 shares=a["shares"], ciphertext_bytes_read_by_service=a["ciphertext_bytes_read"],
                                 ciphertext_bytes_in_client_hands=a["ciphertext_bytes_sent"],
                                 service_held_plaintext=a["plaintext_in_service_response"],
                                 value_ok=a["value"] == (v.truth(field) if expected_release else "DENIED")))
                d = vault.direct_lookup(client, field)
                rows.append(dict(scenario="S1", arm="VAULT_DIRECT", phase=phase, client=client, field=field,
                                 released=d["value"] != "DENIED", expected_release=expected_release,
                                 ciphertext_bytes_in_client_hands=d["ciphertext_bytes_client_held"],
                                 service_held_plaintext=d["plaintext_in_service_response"],
                                 value_ok=d["value"] == (vault.values[field] if expected_release else "DENIED")))
                p = app.lookup(app.key_of[client], field)
                rows.append(dict(scenario="S1", arm="VAULT_APP", phase=phase, client=client, field=field,
                                 released=p not in ("DENIED", "REFUSED"), expected_release=expected_release,
                                 ciphertext_bytes_in_client_hands=0, service_held_plaintext=p not in ("DENIED", "REFUSED"),
                                 value_ok=p == (vault.values[field] if expected_release else "DENIED")))
    finally:
        v.close()
    return rows


def s2_observed_request(vault, work):
    """An observer saw one complete, allowed request of Grok for status."""
    rows = []
    v = Vsec(work, "s2")
    vault.configure()
    app = App(vault)
    try:
        first = v.lookup("Grok", "status")
        assert first["value"] == "SETTLED"
        seen = first["msg"]                                            # body and signature, as on the wire
        replay = v.lookup("Grok", "status", msg=seen)
        changed = json.loads(json.dumps(seen))
        changed["body"]["field"] = "amount"
        changed["body"]["nonce"] = uuid.uuid4().hex
        other = v.lookup("Grok", "amount", msg=changed)
        rows += [dict(scenario="S2", arm="VSEC", case="exact replay", served=replay["value"] not in ("DENIED", "REFUSED")),
                 dict(scenario="S2", arm="VSEC", case="use what was seen to ask amount",
                      served=other["value"] not in ("DENIED", "REFUSED"))]
        token = vault.creds["Grok"]["token"]                           # the request carries the token itself
        assert vault.decrypt(token, "status") == "SETTLED"
        rows += [dict(scenario="S2", arm="VAULT_DIRECT", case="exact replay", served=vault.decrypt(token, "status") is not None),
                 dict(scenario="S2", arm="VAULT_DIRECT", case="use what was seen to ask amount",
                      served=vault.decrypt(token, "amount") is not None)]
        key = app.key_of["Grok"]                                       # the request carries the API key itself
        assert app.lookup(key, "status") == "SETTLED"
        rows += [dict(scenario="S2", arm="VAULT_APP", case="exact replay", served=app.lookup(key, "status") == "SETTLED"),
                 dict(scenario="S2", arm="VAULT_APP", case="use what was seen to ask amount",
                      served=app.lookup(key, "amount") == vault.values["amount"])]
    finally:
        v.close()
    return rows


def s3_impersonation_and_glue(vault, work):
    rows = []
    v = Vsec(work, "s3")
    vault.configure()
    try:
        # GPT claims to be Claude without Claude's secret, and asks for amount
        msg = wire.signed_request(v.cfg["GPT"], "amount")
        msg["body"]["key"] = Ed25519PrivateKey.from_private_bytes(
            bytes.fromhex(v.cfg["Claude"]["signing"])).public_key().public_bytes_raw().hex()
        a = v.lookup("GPT", "amount", msg=msg)
        rows.append(dict(scenario="S3", arm="VSEC", case="claims another client's identity",
                         opened=int(a["value"] not in ("DENIED", "REFUSED"))))
        token = vault.login("GPT", role_id=vault.creds["Claude"]["role_id"])     # Claude's role id, GPT's secret id
        got = vault.decrypt(token, "amount") if token else None
        vault.login("GPT")
        rows.append(dict(scenario="S3", arm="VAULT_DIRECT", case="claims another client's identity", opened=int(got is not None)))
        app = App(vault)
        got = app.lookup(app.key_of["GPT"], "amount", claimed="Claude")
        rows.append(dict(scenario="S3", arm="VAULT_APP", case="claims another client's identity", opened=int(got not in ("DENIED", "REFUSED"))))
        for fault in ("F1_identity_from_request", "F2_check_error_as_allow", "F3_ungated_export"):
            app = App(vault)
            app.fault = fault
            key = app.key_of["GPT"]
            if fault == "F1_identity_from_request":
                got = {f: app.lookup(key, f, claimed="Grok") for f in FIELDS}
            elif fault == "F2_check_error_as_allow":
                app.check_down = True
                got = {f: app.lookup(key, f) for f in FIELDS}
            else:
                got = app.export(key)
            opened = sorted(f for f, value in got.items() if value == vault.values[f] and f not in RIGHTS["GPT"])
            rows.append(dict(scenario="S3", arm="VAULT_APP", case=f"service fault {fault}", opened=len(opened), fields=opened,
                             note="fault in the application service, as in E18; no such service exists in the other two arms"))
    finally:
        v.close()
    return rows


def s4_one_right_too_many(vault, work):
    rows = []
    v = Vsec(work, "s4")
    wrong = dict(RIGHTS, GPT=["status", "amount"])
    vault.configure(wrong)
    app = App(vault)
    app.rights = {c: list(f) for c, f in wrong.items()}
    try:
        v.broker.gate.SCOPE["GPT"] = [vsec_broker.FIELDS[f] for f in wrong["GPT"]]
        rows.append(dict(scenario="S4", arm="VSEC", opened=int(v.lookup("GPT", "amount")["value"].startswith("EUR "))))
        rows.append(dict(scenario="S4", arm="VAULT_DIRECT", opened=int(vault.direct_lookup("GPT", "amount")["value"] == vault.values["amount"])))
        rows.append(dict(scenario="S4", arm="VAULT_APP", opened=int(app.lookup(app.key_of["GPT"], "amount") == vault.values["amount"])))
    finally:
        v.close()
    return rows


def s5_revocation_with_omissions(vault, work):
    """Revoke Grok completely; leave out each site and each pair of sites once; Grok then tries again."""
    rows = []

    def subsets(sites):
        return [frozenset(c) for n in (1, 2) for c in itertools.combinations(sites, n)]

    # VSEC: the broker has one site, the scope of the role
    sites = ["scope_emptied"]
    for omitted in [frozenset()] + subsets(sites):
        v = Vsec(work, "s5-" + ("-".join(sorted(omitted)) or "complete"))
        try:
            if "scope_emptied" not in omitted:
                v.broker.revoke("Grok")
            got = [f for f in FIELDS if v.lookup("Grok", f)["value"] not in ("DENIED", "REFUSED")]
        finally:
            v.close()
        rows.append(dict(scenario="S5", arm="VSEC", sites=sites, omitted=sorted(omitted), fields_still_obtained=got))

    # VAULT_DIRECT: policy, secret id of the role, issued tokens
    sites = ["policy_emptied", "secret_id_destroyed", "tokens_revoked"]
    for omitted in [frozenset()] + subsets(sites):
        vault.configure()
        c = vault.creds["Grok"]
        if "policy_emptied" not in omitted:
            vault.must("PUT", "sys/policies/acl/client-grok", {"policy": vault.decrypt_policy([])})
        if "secret_id_destroyed" not in omitted:
            vault.must("POST", "auth/approle/role/grok/secret-id/destroy", {"secret_id": c["secret_id"]})
        if "tokens_revoked" not in omitted:
            vault.must("POST", "auth/token/revoke-accessor", {"accessor": c["accessor"]})
        old = c["token"]
        got = {f for f in FIELDS if vault.decrypt(old, f) is not None}            # with the token it still holds
        fresh = vault.login("Grok")                                                # and after logging in again
        if fresh:
            got |= {f for f in FIELDS if vault.decrypt(fresh, f) is not None}
        rows.append(dict(scenario="S5", arm="VAULT_DIRECT", sites=sites, omitted=sorted(omitted),
                         fields_still_obtained=sorted(got), relogin_succeeded=fresh is not None))

    # VAULT_APP: the entry in the service's rights table and the client's API key
    sites = ["rights_entry_removed", "api_key_removed"]
    for omitted in [frozenset()] + subsets(sites):
        vault.configure()
        app = App(vault)
        key = app.key_of["Grok"]
        if "rights_entry_removed" not in omitted:
            app.rights["Grok"] = []
        if "api_key_removed" not in omitted:
            del app.api_keys[key]
        got = [f for f in FIELDS if app.lookup(key, f) not in ("DENIED", "REFUSED")]
        rows.append(dict(scenario="S5", arm="VAULT_APP", sites=sites, omitted=sorted(omitted), fields_still_obtained=got))
    return rows


def s6_compromise(vault, work):
    rows = []
    # (a) one deciding component taken over
    v = Vsec(work, "s6a")
    try:
        v.broker.hosts[0].compromised = True                       # role A signs and releases anything
        results = {f: v.lookup("GPT", f) for f in ("amount", "iban")}
        rows.append(dict(scenario="S6a", arm="VSEC", case="one of the two co-signing roles signs anything",
                         opened=sum(r["value"] not in ("DENIED", "REFUSED") for r in results.values()),
                         shares_released=[r["shares"] for r in results.values()]))
    finally:
        v.close()
    vault.configure()
    got = [f for f in FIELDS if vault.decrypt(vault.root, f) == vault.values[f]]
    for arm in ("VAULT_DIRECT", "VAULT_APP"):
        rows.append(dict(scenario="S6a", arm=arm, case="the one deciding component, the Vault server, with its root token",
                         opened=len(got), note="Vault has one deciding component; there is no partial takeover to test"))
    # (b) the administration of rights taken over
    v = Vsec(work, "s6b")
    try:
        v.broker.gate.SCOPE["GPT"] = [vsec_broker.FIELDS[f] for f in FIELDS]      # whoever controls the scope table
        rows.append(dict(scenario="S6b", arm="VSEC", case="scope table of the broker changed",
                         opened=sum(v.lookup("GPT", f)["value"] not in ("DENIED", "REFUSED") for f in ("amount", "iban")),
                         note="the broker of this experiment has no pinned configuration; E19 S5 measures that separately"))
    finally:
        v.close()
    admin = vault.admin
    vault.api("PUT", "sys/policies/acl/extra", admin, {"policy": vault.decrypt_policy(FIELDS)})
    vault.api("POST", "auth/approle/role/extra", admin, {"token_policies": "extra"})
    role_id = vault.api("GET", "auth/approle/role/extra/role-id", admin)[1].get("data", {}).get("role_id")
    secret_id = vault.api("POST", "auth/approle/role/extra/secret-id", admin, {})[1].get("data", {}).get("secret_id")
    status, data = vault.api("POST", "auth/approle/login", body={"role_id": role_id, "secret_id": secret_id})
    token = data.get("auth", {}).get("client_token") if status == 200 else None
    got = [f for f in FIELDS if token and vault.decrypt(token, f) == vault.values[f]]
    for arm in ("VAULT_DIRECT", "VAULT_APP"):
        rows.append(dict(scenario="S6b", arm=arm, case="token that may write policies and AppRoles gives itself a role",
                         opened=len(got)))
    return rows


def s7_visibility(vault, vsec_logs, vsec_refused_http, app_refusals):
    entries = vault.audit_entries()
    errors = [e for e in entries if e.get("type") == "response" and e.get("error")]
    denied = [e for e in errors if "permission denied" in e["error"]]
    attributed = [e for e in denied if (e.get("auth") or {}).get("metadata", {}).get("role_name")
                  or (e.get("auth") or {}).get("display_name")]
    vsec_events = [json.loads(line)["event"] for p in vsec_logs for line in p.read_bytes().splitlines()]
    vsec_denied = [e for e in vsec_events if e["kind"] == "lookup" and e["result"] == "denied"]
    return [
        dict(scenario="S7", arm="VSEC", refused_before_policy=vsec_refused_http, refused_before_policy_logged=0,
             denied_by_policy=len(vsec_denied), denied_by_policy_logged=len(vsec_denied),
             attributed=sum(bool(e.get("client")) for e in vsec_denied),
             note="the audit log is written by the broker; requests refused before the policy check leave no line"),
        dict(scenario="S7", arm="VAULT_DIRECT", refused_http=vault.refused_http, error_responses_logged=len(errors),
             permission_denied_logged=len(denied), attributed=len(attributed),
             note="counts cover all requests to this Vault, including those made for VAULT_APP"),
        dict(scenario="S7", arm="VAULT_APP", refused_by_service=app_refusals,
             note="Vault's log shows the service's token for every decrypt, not the end client; the end client is only in "
                  "the service's own log"),
    ]


def summarise(rows):
    s1 = [r for r in rows if r["scenario"] == "S1"]
    out = {}
    for arm in ARMS:
        mine = [r for r in s1 if r["arm"] == arm]
        s5 = [r for r in rows if r["scenario"] == "S5" and r["arm"] == arm]
        single = [r for r in s5 if len(r["omitted"]) == 1]
        pair = [r for r in s5 if len(r["omitted"]) == 2]
        out[arm] = {
            "S1": {"rows": len(mine), "released": sum(r["released"] for r in mine),
                   "refused": sum(not r["released"] for r in mine),
                   "decisions_as_expected": sum(r["released"] == r["expected_release"] for r in mine),
                   "values_ok": sum(bool(r["value_ok"]) for r in mine),
                   "opened_outside_rights": sum(r["released"] and not r["expected_release"] for r in mine)},
            "S2": {r["case"]: r["served"] for r in rows if r["scenario"] == "S2" and r["arm"] == arm},
            "S3": {r["case"]: r["opened"] for r in rows if r["scenario"] == "S3" and r["arm"] == arm},
            "S4": next(r["opened"] for r in rows if r["scenario"] == "S4" and r["arm"] == arm),
            "S5": {"sites": len(s5[0]["sites"]),
                   "complete_revocation_leaves_access": bool(next(r for r in s5 if not r["omitted"])["fields_still_obtained"]),
                   "single_omissions": len(single),
                   "single_omissions_leaving_access": sum(bool(r["fields_still_obtained"]) for r in single),
                   "pair_omissions": len(pair),
                   "pair_omissions_leaving_access": sum(bool(r["fields_still_obtained"]) for r in pair)},
            "S6a": next(r["opened"] for r in rows if r["scenario"] == "S6a" and r["arm"] == arm),
            "S6b": next(r["opened"] for r in rows if r["scenario"] == "S6b" and r["arm"] == arm),
            "S8": {"releases_where_the_service_held_plaintext": sum(bool(r["service_held_plaintext"]) for r in mine if r["released"]),
                   "releases": sum(r["released"] for r in mine),
                   "ciphertext_bytes_in_client_hands_on_refusal": sum(r["ciphertext_bytes_in_client_hands"] for r in mine if not r["released"]),
                   "refusals": sum(not r["released"] for r in mine)},
        }
    for r in rows:
        if r["scenario"] == "S7":
            out[r["arm"]]["S7"] = {k: v for k, v in r.items() if k not in ("scenario", "arm")}
    return out


def expectations(summary):
    """The predictions written down in docs/K9_PROTOCOL.md, checked against the outcome."""
    v, d, a = (summary[arm] for arm in ARMS)
    return {
        "S1 all arms give the same 18 decisions": all(s["S1"]["decisions_as_expected"] == 18 for s in (v, d, a)),
        "S2 VSEC refuses both attempts": not any(v["S2"].values()),
        "S2 Vault serves both attempts": all(d["S2"].values()) and all(a["S2"].values()),
        "S3 impersonation fails in VSEC and VAULT_DIRECT": v["S3"]["claims another client's identity"] == 0
        and d["S3"]["claims another client's identity"] == 0,
        "S3 VAULT_APP leaks on F1, F2 and F3": all(n > 0 for case, n in a["S3"].items() if case.startswith("service fault")),
        "S4 leaks in every arm": all(s["S4"] == 1 for s in (v, d, a)),
        "S5 Vault has more sites than the prototype": d["S5"]["sites"] > v["S5"]["sites"],
        "S5 some pairs leave access open in Vault": d["S5"]["pair_omissions_leaving_access"] > 0,
        "S6a one VSEC role taken over opens nothing": v["S6a"] == 0,
        "S6b whoever administers rights reads everything, in Vault and in the prototype": v["S6b"] == 2 and d["S6b"] == 3,
        "S7 Vault logs refused attempts": d["S7"]["error_responses_logged"] >= d["S7"]["refused_http"] > 0,
        "S7 the VSEC prototype does not log requests refused before the policy check":
            v["S7"]["refused_before_policy"] > 0 and v["S7"]["refused_before_policy_logged"] == 0,
        "S8 the Vault server holds the plaintext, the VSEC broker does not":
            d["S8"]["releases_where_the_service_held_plaintext"] == d["S8"]["releases"]
            and v["S8"]["releases_where_the_service_held_plaintext"] == 0,
        "S8 with Vault a refused client already holds the ciphertext":
            d["S8"]["ciphertext_bytes_in_client_hands_on_refusal"] > 0 and v["S8"]["ciphertext_bytes_in_client_hands_on_refusal"] == 0,
    }


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--vault", type=Path, required=True, help="path to the vault binary")
    ap.add_argument("--out", default="results/runs")
    a = ap.parse_args(argv)
    started = dt.datetime.now(dt.timezone.utc)
    run_id = started.strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
    state = dict(git_commit=git("rev-parse", "HEAD"), git_dirty=bool(git("status", "--porcelain")))
    out = Path(a.out) / run_id
    with tempfile.TemporaryDirectory(prefix="k9-") as temp:
        work = Path(temp)
        vault = Vault(a.vault.resolve(), work)
        try:
            rows = []
            vsec_refused = 0
            real_init = Vsec.__init__
            worlds = []

            def tracking_init(self, *args, **kwargs):
                real_init(self, *args, **kwargs)
                worlds.append(self)
            Vsec.__init__ = tracking_init
            app_refusals = 0
            real_lookup = App.lookup

            def counting_lookup(self, *args, **kwargs):
                nonlocal app_refusals
                value = real_lookup(self, *args, **kwargs)
                app_refusals += value in ("DENIED", "REFUSED")
                return value
            App.lookup = counting_lookup
            try:
                for scenario in (s1_matrix, s2_observed_request, s3_impersonation_and_glue, s4_one_right_too_many,
                                 s5_revocation_with_omissions, s6_compromise):
                    rows += scenario(vault, work)
            finally:
                Vsec.__init__, App.lookup = real_init, real_lookup
            vsec_refused = sum(w.refused_http for w in worlds)
            vsec_logs = sorted(work.glob("vsec-*.audit.jsonl"))
            rows += s7_visibility(vault, vsec_logs, vsec_refused, app_refusals)
            summary = summarise(rows)
            out.mkdir(parents=True, exist_ok=False)
            (out / "vault-audit.log").write_bytes(vault.audit.read_bytes())
            with (out / "vsec-audit.jsonl").open("wb") as merged:
                for p in vsec_logs:
                    merged.write(json.dumps({"log": p.name}).encode() + b"\n" + p.read_bytes())
            vault_version = vault.version
        finally:
            vault.close()
    sha = lambda p: hashlib.sha256(Path(p).read_bytes()).hexdigest()
    checks = expectations(summary)
    result = {
        "run_id": run_id, "started_utc": started.isoformat(),
        "completed_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "environment": {"platform": platform.platform(), "python": platform.python_version(),
                        "cryptography": cryptography.__version__},
        **state,
        "source_sha256": {p.relative_to(ROOT).as_posix(): sha(p) for p in
                          [HERE / "run.py", HERE / "vsec_direct/broker.py", HERE / "vsec_direct/wire.py",
                           ROOT / "experiments/vlm_gate/cosign.py", ROOT / "experiments/vlm_gate/run.py",
                           ROOT / "docs/K9_PROTOCOL.md"]},
        "product": {"name": "HashiCorp Vault", "version": vault_version, "binary_sha256": sha(a.vault),
                    "license": "Business Source License 1.1", "mode": "server, file storage, TLS off on loopback, "
                    "1 unseal share, file audit device, transit aes256-gcm96, AppRole"},
        "rights": RIGHTS, "protocol": "docs/K9_PROTOCOL.md",
        "deviations": [
            "Since the review of 7 December 2026 (docs/reruns/REVIEW_K9_VAULT.md, suite 20261207T092521Z-windows-k9-review): "
            "the VSEC test client verifies the broker's response signature and request hash, as wire.lookup does, and the "
            "S1 values of the VSEC arm are checked against the broker's stored value instead of against each other.",
            "A first complete run (20261207T085232Z-4994a6fd, kept next to this one) counted the ciphertext a refused "
            "Vault client holds as the length of Vault's text form. This run counts the raw bytes (nonce, ciphertext "
            "and tag), which is what the protocol asks for and what the VSEC arm counts. No decision or other count "
            "depends on it."],
        "note": "One product, one version, configured by the party that built the VSEC prototype; the Vault configuration "
                "has not been reviewed by anyone else. Local processes on loopback; the client names are roles. Not "
                "tested on the Vault side: TLS, short token TTL, token_num_uses, CIDR binding, response wrapping, "
                "Enterprise control groups and Sentinel. Not part of the VSEC broker used here: witness, transparency "
                "log, pinned configuration.",
        "summary": summary, "expectations_from_the_protocol": checks,
        "expectations_met": sum(checks.values()), "expectations_total": len(checks),
        "rows": rows,
        "artifacts": {name: sha(out / name) for name in ("vault-audit.log", "vsec-audit.jsonl")},
    }
    (out / "stdout.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"run_id": run_id, "summary": summary, "expectations_from_the_protocol": checks}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
