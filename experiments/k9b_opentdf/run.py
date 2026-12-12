"""K9b: VSEC next to OpenTDF on the same invoice and agents (docs/K9B_OPENTDF_PROTOCOL.md, fixed before this code).

  python -B -m experiments.k9b_opentdf.run --platform <opentdf> --otdfctl <otdfctl> --source <opentdf checkout> \
      --db-host 127.0.0.1 --db-port 5432 --out <dir outside the checkout>

Needs a running PostgreSQL with user postgres / password changeme (the platform's development defaults); every arm
gets its own fresh database. Arms: VSEC (the unchanged direct-lookup broker, as in E33), OTDF_BEARER (OpenTDF,
plain bearer tokens, DPoP not enforced) and OTDF_DPOP (DPoP-bound tokens, DPoP enforced).
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import platform as pyplatform
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import uuid
from http.client import HTTPConnection
from pathlib import Path

import cryptography
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from experiments.k9_vault import run as k9
from experiments.k9b_opentdf import kas

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
FIELDS, CLIENTS, RIGHTS = k9.FIELDS, k9.CLIENTS, k9.RIGHTS
ATTR = "https://vsec.test/attr/field"
DB_USER, DB_PASSWORD = "postgres", "changeme"
SECRETS = {"opentdf": "admin-secret", "encryptor": "encryptor-secret", "GPT": "gpt-secret", "Claude": "claude-secret",
           "Grok": "grok-secret"}


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def pem_private(key) -> bytes:
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


def kas_keys(where: Path):
    r = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    (where / "kas-private.pem").write_bytes(pem_private(r))
    (where / "kas-cert.pem").write_bytes(r.public_key().public_bytes(serialization.Encoding.PEM,
                                                                      serialization.PublicFormat.SubjectPublicKeyInfo))
    e = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "kas")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(e.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now).not_valid_after(now + dt.timedelta(days=2))
            .sign(e, hashes.SHA256()))
    (where / "kas-ec-private.pem").write_bytes(pem_private(e))
    (where / "kas-ec-cert.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def leaves(obj, path="") -> list[str]:
    if isinstance(obj, dict):
        return [p for k, v in obj.items() for p in leaves(v, f"{path}.{k}" if path else k)]
    if isinstance(obj, list):
        return [p for i, v in enumerate(obj) for p in leaves(v, f"{path}[{i}]")]
    return [path]


class Otdf:
    """One OpenTDF platform with its own database, issuer and keys; everything configured through otdfctl."""

    def __init__(self, arm: str, dpop: bool, args, work: Path):
        self.arm, self.dpop, self.args = arm, dpop, args
        self.dir = work / arm
        self.dir.mkdir()
        self.port, idp_port = free_port(), free_port()
        self.base = f"http://localhost:{self.port}"
        self.issuer = f"http://localhost:{idp_port}/auth/realms/vsec"
        self.token_url = self.issuer + "/protocol/openid-connect/token"
        self.idp_admin = f"http://localhost:{idp_port}"
        self.items: list[dict] = []
        self.db = f"k9b_{arm.lower()}_{uuid.uuid4().hex[:8]}"
        self.psql(f"create database {self.db}")
        kas_keys(self.dir)
        clients = {"opentdf": {"secret": SECRETS["opentdf"], "claims": {"realm_access": {"roles": ["opentdf-admin"]}}},
                   **{c: {"secret": SECRETS[c], "claims": {"realm_access": {"roles": ["opentdf-standard"]}}}
                      for c in ("encryptor", *CLIENTS)}}
        (self.dir / "clients.json").write_text(json.dumps(clients))
        for c in clients:
            self.items.append(dict(category="identity", what=f"client {c} at the issuer"))
        self.config = {
            "logger": {"level": "info", "type": "json", "output": "stderr"},
            "db": {"host": args.db_host, "port": args.db_port, "user": DB_USER, "password": DB_PASSWORD,
                   "database": self.db},
            "services": {"kas": {"registered_kas_uri": self.base,
                                 "keyring": [{"kid": "e1", "alg": "ec:secp256r1"}, {"kid": "r1", "alg": "rsa:2048"}]},
                         "entityresolution": {"mode": "claims"}},
            "server": {"public_hostname": "localhost", "port": self.port, "tls": {"enabled": False},
                       "auth": {"enabled": True, "dpop": {"enforce": dpop}, "audience": self.base, "issuer": self.issuer,
                                "policy": {"client_id_claim": "azp", "groups_claim": "realm_access.roles",
                                           "extension": "g, opentdf-admin, role:admin\ng, opentdf-standard, role:standard\n"}},
                       "cryptoProvider": {"type": "standard", "standard": {"keys": [
                           {"kid": "r1", "alg": "rsa:2048", "private": "kas-private.pem", "cert": "kas-cert.pem"},
                           {"kid": "e1", "alg": "ec:secp256r1", "private": "kas-ec-private.pem", "cert": "kas-ec-cert.pem"}]}}}}
        (self.dir / "opentdf.yaml").write_text(json.dumps(self.config, indent=2))       # JSON is valid YAML
        self.items += [dict(category="platform setting", what=p) for p in leaves(self.config)
                       if not p.startswith("logger")]
        self.items += [dict(category="key", what=k) for k in ("KAS RSA key r1", "KAS EC key e1")]
        self.procs = []
        cmd = [sys.executable, "-B", "-m", "experiments.k9b_opentdf.idp", str(idp_port), self.issuer, self.base,
               str(self.dir / "clients.json"), "--key", str(self.dir / "idp-key.pem")] + (["--bind-dpop"] if dpop else [])
        self.procs.append(subprocess.Popen(cmd, cwd=ROOT, stdout=open(self.dir / "idp.log", "wb"), stderr=subprocess.STDOUT))
        self.wait(self.issuer + "/.well-known/openid-configuration")
        self.procs.append(subprocess.Popen([str(args.platform), "start", "--config-file", "opentdf.yaml"], cwd=self.dir,
                                           stdout=open(self.dir / "platform.log", "wb"), stderr=subprocess.STDOUT))
        self.wait(self.base + "/healthz", seconds=90)
        self.mappings: dict[tuple[str, str], str] = {}
        self.scs: dict[str, str] = {}
        self.tdfs: dict[str, kas.Tdf] = {}
        self.values = {"status": "SETTLED", "amount": "EUR 427.74", "iban": "TEST-" + secrets.token_hex(12).upper()}

    def psql(self, sql):
        subprocess.run(["psql", "-h", self.args.db_host, "-p", str(self.args.db_port), "-U", DB_USER, "-d", "postgres",
                        "-v", "ON_ERROR_STOP=1", "-q", "-c", sql], check=True, env={**os.environ, "PGPASSWORD": DB_PASSWORD},
                       stdout=subprocess.DEVNULL)

    @staticmethod
    def wait(url, seconds=30):
        end = time.time() + seconds
        while time.time() < end:
            try:
                u = url.split("/", 3)
                conn = HTTPConnection(u[2], timeout=2)
                conn.request("GET", "/" + u[3])
                if conn.getresponse().status == 200:
                    return
            except OSError:
                pass
            time.sleep(0.3)
        raise RuntimeError(f"not up: {url}")

    def close(self):
        for p in reversed(self.procs):
            p.terminate()
            try:
                p.wait(10)
            except subprocess.TimeoutExpired:
                p.kill()
        self.psql(f"drop database if exists {self.db} with (force)")

    def otdfctl(self, *args, client="opentdf", count=None):
        creds = json.dumps({"clientId": client, "clientSecret": SECRETS[client]})
        json_flag = ["--json"] if args[0] in ("policy", "encrypt") else []
        t0 = time.time()
        try:
            r = subprocess.run([str(self.args.otdfctl), "--host", self.base, "--with-client-creds", creds, *json_flag,
                                *args], stdin=subprocess.DEVNULL, capture_output=True, timeout=60,
                               env={**os.environ, "HOME": str(self.dir)}, cwd=self.dir)
        finally:
            with open(self.dir.parent / f"{self.arm}-otdfctl.log", "a") as log:
                log.write(f"{time.time() - t0:7.2f}s {client} {' '.join(args)[:200]}\n")
        try:
            out = json.loads(r.stdout or b"null") if json_flag else r.stdout.decode(errors="replace")
        except json.JSONDecodeError:
            out = r.stdout.decode(errors="replace")
        if count:
            self.items.append(dict(category="policy object", what=count))
        return r.returncode, out

    def must(self, *args, **kw):
        rc, out = self.otdfctl(*args, **kw)
        if rc != 0:
            raise RuntimeError(f"otdfctl {' '.join(args)}: {out}")
        return out

    # -- rights ------------------------------------------------------------------------------------------------------
    def setup(self, rights=RIGHTS):
        ns = self.must("policy", "attributes", "namespaces", "create", "--name", "vsec.test", count="namespace vsec.test")
        attr = self.must("policy", "attributes", "create", "--name", "field", "--namespace", ns["id"], "--rule", "ANY_OF",
                         *[x for f in FIELDS for x in ("--value", f)], count="attribute field (ANY_OF)")
        self.value_ids = {v["value"]: v["id"] for v in attr["values"]}
        self.items += [dict(category="policy object", what=f"attribute value {f}") for f in FIELDS]
        for client in CLIENTS:
            sets = [{"condition_groups": [{"boolean_operator": "CONDITION_BOOLEAN_TYPE_ENUM_AND", "conditions": [
                {"subject_external_selector_value": ".azp", "operator": "SUBJECT_MAPPING_OPERATOR_ENUM_IN",
                 "subject_external_values": [client]}]}]}]
            self.scs[client] = self.must("policy", "subject-condition-sets", "create", "--subject-sets", json.dumps(sets),
                                         count=f"subject condition set azp = {client}")["id"]
        for client, fields in rights.items():
            for f in fields:
                self.map(client, f, count=True)
        for f in FIELDS:
            (self.dir / f"{f}.txt").write_text(self.values[f])
            self.must("encrypt", f"{f}.txt", "--out", f"{f}.tdf", "--attr", f"{ATTR}/value/{f}", client="encryptor")
            self.tdfs[f] = kas.Tdf.read(self.dir / f"{f}.tdf")

    def map(self, client, field, count=False):
        out = self.must("policy", "subject-mappings", "create", "--attribute-value-id", self.value_ids[field],
                        "--action", "read", "--subject-condition-set-id", self.scs[client],
                        count=f"subject mapping {client} -> {field}" if count else None)
        self.mappings[(client, field)] = out["id"]

    def unmap(self, client, field):
        self.must("policy", "subject-mappings", "delete", "--id", self.mappings.pop((client, field)), "--force")

    def issuer_client(self, client, enabled):
        conn = HTTPConnection(self.idp_admin.split("//")[1], timeout=5)
        conn.request("POST", f"/admin/{'enable' if enabled else 'disable'}?client={client}", b"")
        assert conn.getresponse().status == 200
        conn.close()

    # -- requests ----------------------------------------------------------------------------------------------------
    def party(self, client) -> kas.Party:
        return kas.Party(client)

    def token(self, client, party: kas.Party) -> dict:
        return kas.get_token(self.token_url, client, SECRETS[client], party.dpop_key if self.dpop else None)

    def request(self, field, token, sender: kas.Party, wrap_to: kas.Party | None = None):
        return kas.rewrap_request(self.base, self.tdfs[field], token, srt_key=sender.dpop_key,
                                  dpop_key=sender.dpop_key if self.dpop else None,
                                  wrap_to_pem=(wrap_to or sender).session_pem())

    def lookup(self, client, field, *, token=None, sender=None, wrap_to=None, request=None):
        """One rewrap for `field`. Returns the outcome, who could open the field, and what the KAS response held."""
        sender = sender or self.party(client)
        if token is None:
            token = self.token(client, sender)
            if token["status"] != 200:
                return dict(result="no token", opened_by=None, value=None, plaintext_in_service_response=False,
                            ciphertext_bytes_held=len(self.tdfs[field].payload), request=None, response=None)
        request = request or self.request(field, token, sender, wrap_to)
        status, raw = kas.send(self.base, request)
        receiver = wrap_to or sender
        outcome, dek = kas.unwrap(status, raw, receiver.session_key)
        value = self.tdfs[field].open(dek).decode() if dek else None
        return dict(result="released" if dek else "refused", detail=outcome[:160], opened_by=receiver.name if dek else None,
                    value=value, value_ok=(value == self.values[field]) if value is not None else None,
                    plaintext_in_service_response=self.values[field].encode() in raw,
                    service_response_bytes=len(raw), ciphertext_bytes_held=len(self.tdfs[field].payload),
                    request=request, response=raw)

    def sdk_decrypt(self, client, field):
        rc, out = self.otdfctl("decrypt", f"{field}.tdf", client=client)
        return out if rc == 0 and isinstance(out, str) else None


def strip(row, raw=False):
    """Rows keep the decision; the raw KAS exchange only where R1, R2 and S8 need it (protocol, 'Uitvoering')."""
    out = {k: v for k, v in row.items() if k not in ("request", "response", "msg")}
    if raw and row.get("response") is not None:
        out["raw_request"] = row["request"]
        out["raw_response"] = row["response"].decode(errors="replace")
    return out


def otdf_arm(arm, dpop, args, work):
    rows, o = [], Otdf(arm, dpop, args, work)
    try:
        t0 = time.time()
        o.setup()
        setup_seconds = round(time.time() - t0, 2)
        # S1 before revocation
        for client in CLIENTS:
            for f in FIELDS:
                r = o.lookup(client, f)
                sdk = o.sdk_decrypt(client, f)
                rows.append(dict(scenario="S1", arm=arm, client=client, field=f, phase="before", allowed=f in RIGHTS[client],
                                 sdk_value_ok=(sdk == o.values[f]) if sdk is not None else None, **strip(r, raw=True)))
        # R1a: someone has Grok's token, not his keys, and names his own key as destination
        grok, thief, third = o.party("Grok"), o.party("thief"), o.party("third party")
        tok = o.token("Grok", grok)
        r = o.lookup("Grok", "status", token=tok, sender=thief)
        rows.append(dict(scenario="R1", arm=arm, case="a: Grok's token, own keys and destination", **strip(r, raw=True)))
        # R1b: Grok himself asks for status wrapped to a third party's key
        r = o.lookup("Grok", "status", token=tok, sender=grok, wrap_to=third)
        rows.append(dict(scenario="R1", arm=arm, case="b: Grok forwards to an unregistered recipient key", **strip(r, raw=True)))
        # R2: one complete, allowed request of Grok, replayed exactly
        seen = o.request("status", tok, grok)
        first = o.lookup("Grok", "status", token=tok, sender=grok, request=seen)
        again = o.lookup("Grok", "status", token=tok, sender=grok, request=seen)
        rows.append(dict(scenario="R2", arm=arm, case="exact replay", first=first["result"], **strip(again, raw=True)))
        # S4: one right too many
        o.map("GPT", "amount")
        r = o.lookup("GPT", "amount")
        o.unmap("GPT", "amount")
        rows.append(dict(scenario="S4", arm=arm, case="GPT also mapped to amount", **strip(r)))
        # I2: revoke Grok; every site omitted once; Grok tries with the token it holds and with a new one
        sites = ["subject mapping Grok -> status", "subject mapping Grok -> amount", "client Grok at the issuer"]
        cases = [("nothing", sites)] + [(s, [x for x in sites if x != s]) for s in sites] \
            + [("both subject mappings (only the issuer client disabled)", sites[2:])]
        for omitted, done in cases:
            held = o.token("Grok", grok)
            for s in done:
                if s.startswith("subject mapping"):
                    o.unmap("Grok", s.rsplit(" ", 1)[1])
                else:
                    o.issuer_client("Grok", False)
            old = [f for f in FIELDS if o.lookup("Grok", f, token=held, sender=grok)["result"] == "released"]
            fresh_party = o.party("Grok")
            fresh = [f for f in FIELDS if o.lookup("Grok", f, sender=fresh_party)["result"] == "released"]
            rows.append(dict(scenario="I2", arm=arm, omitted=omitted, sites=len(sites), opened_with_held_token=old,
                             opened_with_new_token=fresh))
            for s in done:                                          # restore for the next case
                if s.startswith("subject mapping"):
                    o.map("Grok", s.rsplit(" ", 1)[1])
                else:
                    o.issuer_client("Grok", True)
        # S1 after revoking Grok at every site
        for f in RIGHTS["Grok"]:
            o.unmap("Grok", f)
        o.issuer_client("Grok", False)
        for client in CLIENTS:
            for f in FIELDS:
                r = o.lookup(client, f)
                rows.append(dict(scenario="S1", arm=arm, client=client, field=f, phase="after revoking Grok",
                                 allowed=client != "Grok" and f in RIGHTS[client], **strip(r)))
        setup = dict(arm=arm, components=["OpenTDF platform", "PostgreSQL", "OIDC issuer"],
                     items=o.items, counts={c: sum(i["category"] == c for i in o.items)
                                            for c in sorted({i["category"] for i in o.items})},
                     setup_seconds=setup_seconds)
        return rows, setup
    finally:
        o.close()
        for name in ("platform.log", "idp.log"):
            if (o.dir / name).exists():
                shutil.copy(o.dir / name, work / f"{arm}-{name}")


def vsec_arm(work):
    rows = []
    v = k9.Vsec(work, "k9b")
    try:
        truth = {f: v.truth(f) for f in FIELDS}
        for client in CLIENTS:
            for f in FIELDS:
                r = v.lookup(client, f)
                rows.append(dict(scenario="S1", arm="VSEC", client=client, field=f, phase="before", allowed=f in RIGHTS[client],
                                 result="released" if r["value"] not in ("DENIED", "REFUSED") else "refused",
                                 value_ok=(r["value"] == truth[f]) if r["value"] not in ("DENIED", "REFUSED") else None,
                                 plaintext_in_service_response=r.get("plaintext_in_service_response", False),
                                 ciphertext_bytes_held=r["ciphertext_bytes_sent"] if r["value"] in ("DENIED", "REFUSED") else None,
                                 shares=r["shares"]))
        # R1a: a request in Grok's name without Grok's signing key
        seen = k9.wire.signed_request(v.cfg["Grok"], "status")
        thief = k9.Ed25519PrivateKey.generate()
        forged = json.loads(json.dumps(seen))
        forged["body"]["nonce"] = uuid.uuid4().hex
        forged["signature"] = thief.sign(k9.wire.canonical(forged["body"])).hex()
        r = v.lookup("Grok", "status", msg=forged)
        rows.append(dict(scenario="R1", arm="VSEC", case="a: Grok's key named, signed with another key",
                         result="released" if r["value"] not in ("DENIED", "REFUSED") else "refused"))
        rows.append(dict(scenario="R1", arm="VSEC", case="b: Grok forwards to an unregistered recipient key",
                         result="not expressible", detail="the request has no destination field; the broker wraps to the "
                                                          "destination registered for the connector"))
        first = v.lookup("Grok", "status", msg=seen)
        again = v.lookup("Grok", "status", msg=seen)
        rows.append(dict(scenario="R2", arm="VSEC", case="exact replay", first="released" if first["value"] == truth["status"]
                         else "refused", result="released" if again["value"] not in ("DENIED", "REFUSED") else "refused"))
        v.broker.gate.SCOPE["GPT"] = [k9.vsec_broker.FIELDS[f] for f in ("status", "amount")]
        r = v.lookup("GPT", "amount")
        v.broker.gate.SCOPE["GPT"] = [k9.vsec_broker.FIELDS[f] for f in RIGHTS["GPT"]]
        rows.append(dict(scenario="S4", arm="VSEC", case="GPT also has amount in scope",
                         result="released" if r["value"] not in ("DENIED", "REFUSED") else "refused"))
        for omitted in ("nothing", "scope of Grok"):
            if omitted == "nothing":
                v.broker.revoke("Grok")
            opened = [f for f in FIELDS if v.lookup("Grok", f)["value"] not in ("DENIED", "REFUSED")]
            rows.append(dict(scenario="I2", arm="VSEC", omitted=omitted, sites=1, opened_with_held_token=opened,
                             opened_with_new_token=opened, note="VSEC has no bearer token; 'held' is a new request "
                                                                "signed with the same connector key"))
            if omitted == "nothing":
                v.broker.gate.SCOPE["Grok"] = [k9.vsec_broker.FIELDS[f] for f in RIGHTS["Grok"]]
        v.broker.revoke("Grok")
        for client in CLIENTS:
            for f in FIELDS:
                r = v.lookup(client, f)
                rows.append(dict(scenario="S1", arm="VSEC", client=client, field=f, phase="after revoking Grok",
                                 allowed=client != "Grok" and f in RIGHTS[client],
                                 result="released" if r["value"] not in ("DENIED", "REFUSED") else "refused",
                                 value_ok=(r["value"] == truth[f]) if r["value"] not in ("DENIED", "REFUSED") else None,
                                 plaintext_in_service_response=r.get("plaintext_in_service_response", False),
                                 ciphertext_bytes_held=r["ciphertext_bytes_sent"] if r["value"] in ("DENIED", "REFUSED") else None))
    finally:
        v.close()
    items = ([dict(category="identity", what=f"connector registration {c} (signing key and destination)") for c in CLIENTS]
             + [dict(category="policy object", what=f"scope {c}: {', '.join(f)}") for c, f in RIGHTS.items()])
    setup = dict(arm="VSEC", components=["VSEC broker (two role hosts in one process)"], items=items,
                 counts={c: sum(i["category"] == c for i in items) for c in sorted({i["category"] for i in items})})
    return rows, setup


def summarise(rows):
    out = {}
    for arm in ("VSEC", "OTDF_BEARER", "OTDF_DPOP"):
        s1 = [r for r in rows if r["arm"] == arm and r["scenario"] == "S1"]
        out[arm] = {
            "S1_decisions_as_rights": sum((r["result"] == "released") == r["allowed"] for r in s1),
            "S1_rows": len(s1),
            "S1_values_correct": all(r.get("value_ok") is not False for r in s1),
            "S1_sdk_agrees": all((r.get("sdk_value_ok") is True) == (r["result"] == "released") for r in s1
                                 if "sdk_value_ok" in r),
            "S8_plaintext_in_service_response": sum(bool(r.get("plaintext_in_service_response")) for r in s1),
            "S8_releases": sum(r["result"] == "released" for r in s1),
            "S8_ciphertext_bytes_held_when_refused": sum(r.get("ciphertext_bytes_held") or 0 for r in s1
                                                          if r["result"] != "released"),
            **{f"{r['scenario']} {r['case']}": r["result"] for r in rows if r["arm"] == arm and r["scenario"] in ("R1", "R2", "S4")},
            **{f"I2 omitted {r['omitted']}": {"held": r["opened_with_held_token"], "new": r["opened_with_new_token"]}
               for r in rows if r["arm"] == arm and r["scenario"] == "I2"},
        }
    return out


def expectations(summary, setups):
    v, b, d = summary["VSEC"], summary["OTDF_BEARER"], summary["OTDF_DPOP"]
    ra, rb = "R1 a: Grok's token, own keys and destination", "R1 b: Grok forwards to an unregistered recipient key"
    n = {s["arm"]: s for s in setups}
    total = lambda arm: sum(n[arm]["counts"].values())
    i2 = lambda s, k: s[f"I2 omitted {k}"]
    return {
        "S1 all three arms give the same 18 decisions": all(x["S1_decisions_as_rights"] == x["S1_rows"] == 18 for x in (v, b, d)),
        "R1a OTDF_BEARER releases to whoever holds the token": b[ra] == "released",
        "R1a OTDF_DPOP refuses": d[ra] == "refused",
        "R1a VSEC refuses": v["R1 a: Grok's key named, signed with another key"] == "refused",
        "R1b both OpenTDF arms release to the third party's key": b[rb] == d[rb] == "released",
        "R1b not expressible in VSEC": v[rb] == "not expressible",
        "R2 OTDF_BEARER serves the replay": b["R2 exact replay"] == "released",
        "R2 VSEC refuses the replay": v["R2 exact replay"] == "refused",
        "S4 leaks in every arm": all(x[k] == "released" for x in (v, b, d) for k in x if k.startswith("S4")),
        "S8 no plaintext in the service response in any arm": all(x["S8_plaintext_in_service_response"] == 0 for x in (v, b, d)),
        "S8 refused OpenTDF clients already hold ciphertext, VSEC clients none":
            b["S8_ciphertext_bytes_held_when_refused"] > 0 and d["S8_ciphertext_bytes_held_when_refused"] > 0
            and v["S8_ciphertext_bytes_held_when_refused"] == 0,
        "I1 OpenTDF needs more configuration items and components than VSEC":
            total("OTDF_BEARER") > total("VSEC") and len(n["OTDF_BEARER"]["components"]) > len(n["VSEC"]["components"]),
        "I2 removing both mappings closes Grok at the next rewrap, also for a held token":
            all(i2(x, "client Grok at the issuer") == {"held": [], "new": []} for x in (b, d)),
        "I2 only disabling the issuer client leaves a held token working":
            all(i2(x, "both subject mappings (only the issuer client disabled)") == {"held": ["status", "amount"], "new": []}
                for x in (b, d)),
        "I2 omitting one of Grok's two mappings leaves that field open":
            all(i2(x, "subject mapping Grok -> status")["held"] == ["status"]
                and i2(x, "subject mapping Grok -> amount")["held"] == ["amount"] for x in (b, d)),
    }


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--platform", type=Path, required=True)
    ap.add_argument("--otdfctl", type=Path, required=True)
    ap.add_argument("--source", type=Path, help="the OpenTDF checkout the binaries were built from")
    ap.add_argument("--db-host", default="127.0.0.1")
    ap.add_argument("--db-port", type=int, default=5432)
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args(argv)
    started = dt.datetime.now(dt.timezone.utc)
    run_id = started.strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
    state = dict(git_commit=k9.git("rev-parse", "HEAD"), git_dirty=bool(k9.git("status", "--porcelain")))
    sha = lambda p: hashlib.sha256(Path(p).read_bytes()).hexdigest()
    out = a.out / run_id
    with tempfile.TemporaryDirectory(prefix="k9b-") as temp:
        work = Path(temp)
        rows, setups = [], []
        try:
            for fn in (lambda: vsec_arm(work), lambda: otdf_arm("OTDF_BEARER", False, a, work),
                       lambda: otdf_arm("OTDF_DPOP", True, a, work)):
                r, s = fn()
                rows += r
                setups.append(s)
        except BaseException as error:                      # a failed run keeps its logs and what it had measured
            out.mkdir(parents=True, exist_ok=False)
            for p in sorted(work.glob("*.log")) + sorted(work.glob("*.audit.jsonl")):
                shutil.copy(p, out / p.name)
            (out / "failed.json").write_text(json.dumps({
                "run_id": run_id, "started_utc": started.isoformat(), **state, "error": repr(error),
                "rows_so_far": rows, "setup_so_far": setups}, indent=2, default=str) + "\n")
            raise
        out.mkdir(parents=True, exist_ok=False)
        for p in sorted(work.glob("*.log")) + sorted(work.glob("*.audit.jsonl")):
            shutil.copy(p, out / p.name)
    summary = summarise(rows)
    checks = expectations(summary, setups)
    opentdf_commit = subprocess.run(["git", "-C", str(a.source), "rev-parse", "HEAD"], capture_output=True,
                                    text=True).stdout.strip() if a.source else "not given"
    result = {
        "run_id": run_id, "started_utc": started.isoformat(), "completed_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "environment": {"platform": pyplatform.platform(), "python": pyplatform.python_version(),
                        "cryptography": cryptography.__version__},
        **state,
        "opentdf": {"commit": opentdf_commit, "platform_sha256": sha(a.platform), "otdfctl_sha256": sha(a.otdfctl)},
        "source_sha256": {p.relative_to(ROOT).as_posix(): sha(p) for p in
                          [HERE / "run.py", HERE / "kas.py", HERE / "idp.py", ROOT / "experiments/k9_vault/run.py",
                           ROOT / "experiments/k9_vault/vsec_direct/broker.py", ROOT / "docs/K9B_OPENTDF_PROTOCOL.md"]},
        "protocol": "docs/K9B_OPENTDF_PROTOCOL.md",
        "deviations": [
            "The command takes three optional arguments beyond the registered ones: --source (the OpenTDF checkout, "
            "to record its commit) and --db-host/--db-port (where PostgreSQL listens). They change no scenario.",
            "I2 adds one case to the single omissions: both subject mappings kept and only the issuer client disabled, "
            "because the protocol's expectation for I2 names exactly that case.",
            "I1 counts as 'platform setting' every leaf of the configuration file this run writes (logger excluded). "
            "Which of them equal OpenTDF's defaults was not determined, so that number is an upper bound; policy "
            "objects, identities, keys and components are counted exactly.",
        ],
        "summary": summary, "setup": setups,
        "expectations_from_the_protocol": checks, "expectations_met": sum(checks.values()),
        "expectations_total": len(checks), "rows": rows,
        "artifacts": {p.name: sha(p) for p in sorted(out.iterdir())},
    }
    (out / "stdout.json").write_text(json.dumps(result, indent=2, ensure_ascii=False, default=str) + "\n", encoding="utf-8")
    print(json.dumps({"run_id": run_id, "expectations": checks, "summary": summary}, indent=2, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
