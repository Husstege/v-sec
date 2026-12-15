"""The coupling between the app and the broker (docs/PRODUCT_KEY_PATCH_PROTOCOL.md, design 6, T7 and T8).

The app side (experiments/product_key/tool, `ingest`) opens the storage with one key request and reads the packs; its
rows come in over a pipe and go straight into the broker's store, split over the two roles as in E34 and E42 (each
unit key is the XOR of one share per role). The broker and its roles are those of E34 with the repairs of E42,
unchanged, except that the store holds every ingested invoice instead of one fixed invoice 427.

Opening the app gives an agent nothing: an agent gets a field only through the broker, with an approval for task,
field, invoice and recipient. T7 checks that for Grok, invoice 427, status, recipient A; T8 searches everything the
agent received for the runtime key, the storage context and the prf output (with the tool's `scan`, so that those
secrets never reach Python or a file).
"""

from __future__ import annotations

import hashlib
import json
import secrets
import shutil
import subprocess
import tempfile
import threading
import uuid
from http.client import HTTPConnection
from http.server import HTTPServer
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from experiments.approval_binding import run as e34
from experiments.k9_vault import run as k9

vsec_broker, wire = e34.vsec_broker, e34.wire


def ingest(command: list[str]) -> tuple[dict[int, dict[str, str]], str]:
    """Runs the app side and reads its rows from the pipe. Returns {invoice: {field: value}} and its summary line."""
    proc = subprocess.run(command, capture_output=True, text=True, timeout=900)
    if proc.returncode != 0:
        raise RuntimeError("ingest refused: " + proc.stderr.strip()[-500:])
    data: dict[int, dict[str, str]] = {}
    for line in proc.stdout.splitlines():
        row = json.loads(line)
        if row["field"] not in vsec_broker.FIELDS:
            continue
        data.setdefault(int(row["invoice"]), {})[row["field"]] = row["value"]
    return data, proc.stderr.strip()


class ProductBroker(e34.ApprovalBroker):
    """E34's approval broker with the store filled from the app's rows."""

    def __init__(self, repo, creds, output, port, credential: bytes, clock, data: dict[int, dict[str, str]]):
        super().__init__(repo, creds, output, port, credential, clock)
        run = self.gate                                    # experiments.vlm_gate.cosign (unit names, AES-GCM)
        self.vault.blobs = {}                              # the fixed test values of the plain broker are dropped
        for invoice, fields in data.items():
            if not 0 <= invoice < 512:
                raise ValueError("invoice outside the unit range of the contract")
            for field, value in fields.items():
                unit = run.unit_name(vsec_broker.FIELDS[field], invoice)
                nonce = secrets.token_bytes(12)
                self.vault.blobs[unit] = nonce, AESGCM(self.vault.unit_key(unit)).encrypt(nonce, value.encode(), unit.encode())
        self.invoices = set(data)
        self.log("ingest", {"invoices": len(self.invoices), "units": len(self.vault.blobs)})

    def handle(self, msg):
        """vsec_broker.Broker.handle, with any ingested invoice instead of only 427."""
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
            nbytes = 0
            if all(releases):
                name = g.unit_name(req["region"], req["unit"])
                if any(r[0] != name for r in releases):
                    raise RuntimeError("unit mismatch")
                nonce, ct = self.vault.blobs[name]
                nbytes = len(nonce) + len(ct)
                result.update(result="released", unit=name, nonce=nonce.hex(), ct=ct.hex(),
                              shares=[{k: v.hex() for k, v in r[1].items()} for r in releases])
            self.log("lookup", dict(client=client, request=msg, result=result["result"], ciphertext_bytes=nbytes,
                                    shares=sum(r is not None for r in releases)))
            return {"body": result, "signature": self.signer.sign(wire.canonical(result)).hex()}


def signed_request(config, field, invoice):
    signer = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(config["signing"]))
    body = dict(epoch=config["epoch"], key=signer.public_key().public_bytes_raw().hex(),
                invoice=invoice, field=field, nonce=uuid.uuid4().hex)
    return dict(body=body, signature=signer.sign(wire.canonical(body)).hex())


class ProductWorld:
    """One product broker with its two roles, one registered approver key, and what the agents receive."""

    def __init__(self, work: Path, data, credential: bytes, clock):
        self.work, self.clock = work, clock
        self.creds = Path(tempfile.mkdtemp(prefix="creds-", dir=work))
        self.audit = work / "broker-audit.jsonl"
        self.received = work / "agent-received"            # everything an agent got, for T8
        self.received.mkdir()
        self.http = HTTPServer(("127.0.0.1", 0), vsec_broker.Handler)
        self.broker = self.http.broker = ProductBroker(e34.ROOT, self.creds, self.audit, self.http.server_port,
                                                       bytes(credential), clock, data)
        threading.Thread(target=self.http.serve_forever, daemon=True).start()
        self.cfg = {c: json.loads((self.creds / f"{c}.json").read_bytes()) for c in k9.CLIENTS}
        for c in k9.CLIENTS:                               # the agent's own connector configuration
            shutil.copy(self.creds / f"{c}.json", self.received / f"connector-{c}.json")
        self.count = 0

    def close(self):
        self.http.shutdown()
        self.http.server_close()
        shutil.rmtree(self.creds, ignore_errors=True)

    def events(self):
        return [json.loads(line)["event"] for line in self.audit.read_bytes().splitlines()]

    def revoke(self, label):
        approval_id = self.broker.revoke_approval(label)
        for host in self.broker.hosts:
            host.revoke(approval_id)
        return approval_id

    def set_recipient(self, label, public_der: bytes):
        """The operator registers another recipient for this agent (as in E34 B3, after a valid intake)."""
        key = self.broker.label_key(label)
        self.broker.registry[key] = (label, public_der)

    def lookup(self, client, field, invoice, expected=None):
        msg = signed_request(self.cfg[client], field, invoice)
        conn = HTTPConnection("127.0.0.1", self.http.server_port, timeout=10)
        try:
            conn.request("POST", "/lookup", wire.canonical(msg), {"Content-Type": "application/json"})
            response = conn.getresponse()
            raw = response.read()
        finally:
            conn.close()
        self.count += 1
        (self.received / f"response-{self.count:02d}.bin").write_bytes(raw)
        if response.status != 200:
            return dict(client=client, field=field, invoice=invoice, result="refused_before_policy", shares=0,
                        ciphertext_bytes=0, readable=False, value_ok=None)
        body = json.loads(raw)["body"]
        event = [e for e in self.events() if e["kind"] == "lookup"][-1]
        value = None
        if body["result"] == "released":
            try:
                value = k9.Vsec.open(self.cfg[client], body)
            except Exception:
                value = None                               # released to another recipient: this agent cannot open it
        if value is not None:
            (self.received / f"value-{self.count:02d}.txt").write_text(value)
        return dict(client=client, field=field, invoice=invoice, result=event["result"], shares=event["shares"],
                    ciphertext_bytes=event["ciphertext_bytes"], readable=value is not None,
                    value_ok=None if expected is None or value is None else value == expected)


def t7(world: ProductWorld, approve, truth: dict[int, dict[str, str]]) -> dict:
    """T7: after opening the app, an approval for Grok, invoice 427, status, recipient A; then the five requests.

    `approve(record)` returns the WebAuthn assertion for the record (a YubiKey on Windows, software in the tests)."""
    record = world.broker.issue("Grok", ["status"], 10, "Maandrapport betaalstatus")
    shown = e34.render(record)
    assertion = approve(record, shown)
    accepted, reason = world.broker.submit(record, assertion)
    rows = {"approval": {"accepted": accepted, "reason": reason, "record": record, "shown": shown}}
    rows["status_427_to_A"] = world.lookup("Grok", "status", 427, truth[427]["status"])
    rows["amount_427"] = world.lookup("Grok", "amount", 427)
    rows["iban_427"] = world.lookup("Grok", "iban", 427)
    rows["status_428"] = world.lookup("Grok", "status", 428)
    recipient_b = X25519PrivateKey.generate()
    world.set_recipient("Grok", wire.public_der(recipient_b))
    rows["status_427_to_B"] = world.lookup("Grok", "status", 427)
    zero = lambda r: r["shares"] == 0 and r["ciphertext_bytes"] == 0 and not r["readable"]
    rows["expectations"] = {
        "approval accepted": accepted,
        "status to A: 2 shares and the right value": rows["status_427_to_A"]["shares"] == 2
            and rows["status_427_to_A"]["value_ok"] is True,
        "amount, iban, status of 428 and status to B: 0 shares and 0 bytes": all(
            zero(rows[k]) for k in ("amount_427", "iban_427", "status_428", "status_427_to_B")),
    }
    return rows


def windows_approver(confirm, evidence: dict):
    """The approval of T7 with a real key, as in the hardware arm of E34: register the approver once (PIN and touch),
    then per record show it, ask the operator to type JA, and get one assertion over its SHA-256 (PIN and touch).
    Returns the credential and `approve(record, shown)` for t7()."""
    from dataclasses import replace
    from experiments.approval_binding import hardware as e34hw
    client = e34hw.windows_client()
    evidence.setdefault("counter", dict(registration=None, assertion=None, status="not_observed"))
    server, credential = e34hw.enroll(client, "ES256", evidence)

    def approve(record, shown):
        print(shown, flush=True)
        if not confirm():
            raise RuntimeError("Approval cancelled by operator")
        options, state = server.authenticate_begin([credential], user_verification=e34hw.UV,
                                                   challenge=e34.challenge(record))
        assertion = client.get_assertion(replace(options.public_key, hints=e34hw.HINT)).get_response(0)
        server.authenticate_complete(state, [credential], assertion)
        counter = assertion.response.authenticator_data.counter
        evidence["counter"]["assertion"] = counter
        if counter <= (evidence["counter"]["registration"] or 0):
            evidence["counter"]["status"] = "counter_not_increasing"
            raise ValueError("Assertion counter did not exceed registration counter")
        evidence["counter"]["status"] = "increased"
        return assertion

    return credential, approve
