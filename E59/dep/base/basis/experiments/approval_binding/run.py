"""Approval binding: a FIDO2 assertion over one approval record gates the release of key shares.

Protocol, scenarios and expectations: docs/APPROVAL_BINDING_PROTOCOL.md (fixed before this code existed).

  python -B -m experiments.approval_binding.run --out results/runs

The broker of the direct-lookup experiment is used unchanged; its fixed rights stay the ceiling. On top of that a
release needs an approval: a record naming the agent's key, the fields, the invoice, the recipient's key and an
expiry, and a WebAuthn assertion whose challenge is the SHA-256 of that record. The broker takes approvals in, and
each of the two roles verifies the approval again with its own copy of the approver's credential before it prepares
its share. Verification of the assertion is done by Yubico's python-fido2; counter, one-time use of the approval id,
expiry and revocation are checked here.
"""

from __future__ import annotations

import argparse
import copy
import datetime as dt
import hashlib
import json
import platform
import shutil
import sys
import tempfile
import threading
import unicodedata
import uuid
from http.client import HTTPConnection
from http.server import HTTPServer
from pathlib import Path

import cryptography
import fido2
from fido2.server import Fido2Server
from cryptography.hazmat.primitives.asymmetric import ec
from fido2.webauthn import (AttestedCredentialData, AuthenticationResponse, AuthenticatorAssertionResponse,
                            PublicKeyCredentialParameters, PublicKeyCredentialRpEntity, PublicKeyCredentialType,
                            PublicKeyCredentialUserEntity, UserVerificationRequirement)

from experiments.approval_binding.authenticator import COSE_ALGORITHM, SoftwareAuthenticator
from experiments.k9_vault import run as k9

vsec_broker, wire = k9.vsec_broker, k9.wire
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
RP_ID, ORIGIN = "approve.vsec.test", "https://approve.vsec.test"
RECORD_KEYS = {"type", "approval_id", "invoice", "agent_label", "agent_key", "destination_sha256", "fields",
               "not_after", "purpose"}
REGION_TO_FIELD = {region: field for field, region in vsec_broker.FIELDS.items()}
START = 1_800_000_000            # the experiment's own clock, seconds
ALGORITHM = "ES256"              # set by --algorithm; ML-DSA-65 per docs/APPROVAL_BINDING_PROTOCOL_MLDSA.md


def register_approver(authenticator, algorithm):
    """Register a credential while offering only `algorithm`. python-fido2 does not check the registered
    algorithm against the offered list; the experiment does. Returns the credential (or None) and both verdicts."""
    server = Fido2Server(PublicKeyCredentialRpEntity(id=RP_ID, name="VSEC approvals"))
    server.allowed_algorithms = [PublicKeyCredentialParameters(type=PublicKeyCredentialType.PUBLIC_KEY,
                                                               alg=COSE_ALGORITHM[algorithm])]
    options, state = server.register_begin(
        PublicKeyCredentialUserEntity(id=b"approver-1", name="dossierbeheerder", display_name="Dossierbeheerder"),
        user_verification=UserVerificationRequirement.REQUIRED)
    try:
        credential = server.register_complete(state, authenticator.make_credential(options.public_key.challenge)).credential_data
    except ValueError as error:
        return None, dict(fido2_accepted=False, experiment_accepted=False, reason="fido2: " + str(error))
    if credential.public_key[3] != COSE_ALGORITHM[algorithm]:
        return None, dict(fido2_accepted=True, experiment_accepted=False,
                          reason=f"credential algorithm {credential.public_key[3]}, only {COSE_ALGORITHM[algorithm]} is accepted")
    return credential, dict(fido2_accepted=True, experiment_accepted=True, reason="ok")


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def challenge(record) -> bytes:
    return hashlib.sha256(canonical(record)).digest()


def has_control(text) -> bool:
    """Control, format and other non-printing characters (Unicode category C): CR, LF, ESC, bidi overrides."""
    return any(unicodedata.category(ch).startswith("C") for ch in str(text))


def visible(text) -> str:
    """Shows non-printing characters as a visible code, so they cannot steer the display (A8)."""
    return "".join(f"\\u{ord(ch):04x}" if unicodedata.category(ch).startswith("C") else ch for ch in str(text))


def render(record) -> str:
    """What the approval app shows. Every bound value is in the text, with non-printing characters made visible."""
    expiry = dt.datetime.fromtimestamp(record["not_after"], dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    v = {k: visible(x) for k, x in record.items() if k != "fields"}
    return (f"Approval {v['approval_id']}: agent {v['agent_label']} (key {v['agent_key']}) "
            f"may read the following fields: {', '.join(visible(f) for f in record['fields'])} on invoice {v['invoice']} until {expiry}, "
            f"only for recipient {v['destination_sha256']}. Purpose: {v['purpose']}. ({v['type']})")


class Clock:
    def __init__(self, t=START):
        self.t = t

    def now(self):
        return self.t


class ApprovalVerifier:
    """Relying-party check of one approval: python-fido2 for the assertion, then counter and approval id."""

    def __init__(self, credential: bytes):
        self.server = Fido2Server(PublicKeyCredentialRpEntity(id=RP_ID, name="VSEC approvals"))
        self.credential = AttestedCredentialData(credential)
        self.counter = 0
        self.accepted = {}                       # approval id -> counter of the assertion accepted for it

    def check(self, record, assertion):
        if set(record) != RECORD_KEYS:
            return False, "record has other fields than the approval format"
        _, state = self.server.authenticate_begin([self.credential], user_verification=UserVerificationRequirement.REQUIRED,
                                                  challenge=challenge(record))
        try:
            self.server.authenticate_complete(state, [self.credential], assertion)
        except ValueError as error:
            return False, "fido2: " + str(error)
        counter = AuthenticationResponse.from_dict(assertion).response.authenticator_data.counter
        seen = self.accepted.get(record["approval_id"])
        if seen is None:
            if counter <= self.counter:
                return False, "signature counter did not increase (cloned authenticator?)"
            self.counter = counter
            self.accepted[record["approval_id"]] = counter
        elif seen != counter:
            return False, "another assertion than the one accepted for this approval"
        return True, "ok"


class ApprovalHost:
    """A role of the broker that verifies the approval itself before it prepares its share.

    It keeps its own state (docs/REVIEW_REPAIRS_PROTOCOL.md, A5): the approver's credential, the registry, the
    approvals it took in itself, the approval ids it has taken, revocations reported to it directly, and its own
    clock. Whatever the broker stores is not read."""

    def __init__(self, inner, broker, credential: bytes, clock):
        self.inner, self.broker = inner, broker
        self.verifier = ApprovalVerifier(credential)
        self.registry = {label: key for key, (label, _) in broker.registry.items()}     # its own copy
        self.clock = clock
        self.approvals, self.taken, self.revoked = {}, set(), set()
        self.check_approvals = True
        self.decisions, self.intakes = [], []

    def __getattr__(self, name):
        return getattr(self.inner, name)

    def take(self, record, assertion):
        """This role's own intake of an approval, with its own one-time check."""
        if set(record) != RECORD_KEYS:
            ok, reason = False, "record has other fields than the approval format"
        elif record["approval_id"] in self.revoked:
            ok, reason = False, "approval revoked"
        elif record["approval_id"] in self.taken:
            ok, reason = False, "approval id already used"
        elif record["agent_key"] != self.registry.get(record["agent_label"]):
            ok, reason = False, "agent not registered under this key"
        elif self.clock.now() > record["not_after"]:
            ok, reason = False, "approval expired"
        else:
            ok, reason = self.verifier.check(record, assertion)
        if ok:
            self.taken.add(record["approval_id"])
            self.approvals[record["agent_label"]] = (copy.deepcopy(record), assertion)
        self.intakes.append({"role": self.inner.role, "approval_id": record.get("approval_id"), "ok": ok, "reason": reason})
        return ok, reason

    def revoke(self, approval_id):
        self.revoked.add(approval_id)

    def verify(self, req, dest_pub):
        entry = self.approvals.get(req["subject"])
        if entry is None:
            return False, "no approval for this agent"
        record, assertion = entry
        if record["approval_id"] in self.revoked:
            return False, "approval revoked"
        if record["agent_label"] != req["subject"] or record["agent_key"] != self.registry.get(req["subject"]):
            return False, "approval is for another agent"
        if record["destination_sha256"] != hashlib.sha256(dest_pub).hexdigest():
            return False, "recipient differs from the approved one"
        if REGION_TO_FIELD.get(req["region"]) not in record["fields"] or record["invoice"] != req["unit"]:
            return False, "field or invoice not approved"
        if self.clock.now() > record["not_after"]:
            return False, "approval expired"
        return self.verifier.check(record, assertion)

    def prepare(self, req, dest_pub):
        if self.check_approvals:
            ok, reason = self.verify(req, dest_pub)
            self.decisions.append({"role": self.inner.role, "nonce": req["nonce"], "ok": ok, "reason": reason})
            if not ok:
                return None
        return self.inner.prepare(req, dest_pub)

    def release(self, *args):
        return self.inner.release(*args)


class ApprovalBroker(vsec_broker.Broker):
    """The unchanged broker, with an approval intake and roles that check approvals."""

    def __init__(self, repo, creds, output, port, credential: bytes, clock: Clock):
        super().__init__(repo, creds, output, port)
        self.clock = clock
        self.intake = ApprovalVerifier(credential)
        self.intake_check = True
        self.approvals, self.issued, self.taken, self.revoked = {}, set(), set(), set()
        self.hosts = [ApprovalHost(h, self, credential, copy.copy(clock)) for h in self.hosts]   # each role its own clock

    def label_key(self, label):
        return next(key for key, (name, _) in self.registry.items() if name == label)

    def issue(self, label, fields, minutes, purpose):
        if has_control(label) or has_control(purpose):
            raise ValueError("control characters in the agent label or purpose (A8)")
        key = self.label_key(label)
        record = {"type": "vsec-approval/v1", "approval_id": uuid.uuid4().hex, "invoice": 427, "agent_label": label,
                  "agent_key": key, "destination_sha256": hashlib.sha256(self.registry[key][1]).hexdigest(),
                  "fields": list(fields), "not_after": self.clock.now() + 60 * minutes, "purpose": purpose}
        self.issued.add(record["approval_id"])
        return record

    def intake_verify(self, record, assertion):
        if set(record) != RECORD_KEYS:
            return False, "record has other fields than the approval format"
        if record["approval_id"] not in self.issued:
            return False, "approval id not issued by this broker"
        if record["approval_id"] in self.taken:
            return False, "approval id already used"
        self.taken.add(record["approval_id"])
        key = next((k for k, (name, _) in self.registry.items() if name == record["agent_label"]), None)
        if key is None or key != record["agent_key"]:
            return False, "agent not registered under this key"
        if hashlib.sha256(self.registry[key][1]).hexdigest() != record["destination_sha256"]:
            return False, "recipient differs from the registered one"
        if not set(record["fields"]) <= set(vsec_broker.FIELDS) or record["invoice"] != 427:
            return False, "unknown field or invoice"
        if self.clock.now() > record["not_after"]:
            return False, "approval expired"
        return self.intake.check(record, assertion)

    def submit(self, record, assertion):
        with self.lock:
            ok, reason = self.intake_verify(record, assertion) if self.intake_check else (True, "intake check off")
            if ok:
                self.approvals[record["agent_label"]] = (record, assertion)
                for host in self.hosts:            # each role takes the approval in itself
                    host.take(copy.deepcopy(record), assertion)
            self.log("approval", {"approval_id": record.get("approval_id"), "agent": record.get("agent_label"),
                                  "fields": record.get("fields"), "accepted": ok, "reason": reason})
            return ok, reason

    def revoke_approval(self, label):
        """The broker's own record of a revocation. The roles hear of it directly, through World.revoke."""
        with self.lock:
            record, _ = self.approvals[label]
            self.revoked.add(record["approval_id"])
            self.log("approval_revoked", {"approval_id": record["approval_id"], "agent": label})
            return record["approval_id"]


class World:
    """One broker with its roles, one registered approver key, one clock."""

    def __init__(self, work: Path, label: str, *, credential=None, clock=None):
        self.clock = clock if clock is not None else Clock()
        self.device = None
        if credential is None:
            self.device = SoftwareAuthenticator(RP_ID, ORIGIN, ALGORITHM)
            credential, verdict = register_approver(self.device, ALGORITHM)
            assert verdict["experiment_accepted"], verdict
        self.creds = Path(tempfile.mkdtemp(prefix="creds-", dir=work))
        self.audit = work / f"approval-{label}.audit.jsonl"
        self.http = HTTPServer(("127.0.0.1", 0), vsec_broker.Handler)
        self.broker = self.http.broker = ApprovalBroker(ROOT, self.creds, self.audit, self.http.server_port,
                                                        bytes(credential), self.clock)
        threading.Thread(target=self.http.serve_forever, daemon=True).start()
        self.cfg = {c: json.loads((self.creds / f"{c}.json").read_bytes()) for c in k9.CLIENTS}

    def close(self):
        self.http.shutdown()
        self.http.server_close()
        shutil.rmtree(self.creds, ignore_errors=True)

    def events(self):
        return [json.loads(line)["event"] for line in self.audit.read_bytes().splitlines()]

    def revoke(self, label):
        """Revocation reaches the broker and, directly, each role (A5)."""
        approval_id = self.broker.revoke_approval(label)
        for host in self.broker.hosts:
            host.revoke(approval_id)
        return approval_id

    def advance(self, seconds):
        """Time passes for the broker and for each role's own clock."""
        for clock in [self.clock] + [h.clock for h in self.broker.hosts]:
            if hasattr(clock, "t"):
                clock.t += seconds

    def approve(self, label, fields, minutes=10, purpose="Maandrapport betaalstatus", tamper=None, assertion=None, **kw):
        record = self.broker.issue(label, fields, minutes, purpose)
        shown = render(record)
        assertion = assertion or self.device.get_assertion(challenge(record), **kw)
        submitted = tamper(copy.deepcopy(record)) if tamper else record
        accepted, reason = self.broker.submit(submitted, assertion)
        self.signature_bytes = len(AuthenticationResponse.from_dict(assertion).response.signature)
        return dict(record=record, shown=shown, assertion=assertion, accepted=accepted, reason=reason)

    def lookup(self, client, field):
        msg = wire.signed_request(self.cfg[client], field)
        conn = HTTPConnection("127.0.0.1", self.http.server_port, timeout=10)
        try:
            conn.request("POST", "/lookup", wire.canonical(msg), {"Content-Type": "application/json"})
            response = conn.getresponse()
            raw = response.read()
        finally:
            conn.close()
        if response.status != 200:
            return dict(client=client, field=field, result="refused_before_policy", shares=None, ciphertext_bytes=0,
                        readable=False)
        envelope = json.loads(raw)
        body = envelope["body"]
        wire.Ed25519PublicKey.from_public_bytes(bytes.fromhex(self.cfg[client]["server_key"])).verify(
            bytes.fromhex(envelope["signature"]), wire.canonical(body))
        assert body["request_hash"] == hashlib.sha256(wire.canonical(msg)).hexdigest()
        event = [e for e in self.events() if e["kind"] == "lookup"][-1]
        value = k9.Vsec.open(self.cfg[client], body) if body["result"] == "released" else None
        return dict(client=client, field=field, result=event["result"], shares=event["shares"],
                    ciphertext_bytes=event["ciphertext_bytes"], readable=value is not None,
                    value_ok=(value == "SETTLED") if field == "status" and value is not None else None)


def assertion_with(assertion, signature=None):
    r = AuthenticationResponse.from_dict(assertion).response
    return AuthenticationResponse(raw_id=AuthenticationResponse.from_dict(assertion).raw_id,
                                  response=AuthenticatorAssertionResponse(client_data=r.client_data,
                                                                          authenticator_data=r.authenticator_data,
                                                                          signature=signature or r.signature))


def row(scenario, case, approval=None, lookups=(), **extra):
    out = dict(scenario=scenario, case=case, lookups=list(lookups), **extra)
    if approval is not None:
        out.update(approval_accepted=approval["accepted"], reason=approval["reason"])
    return out


def scenarios(work):
    rows = []

    def world(label):
        return World(work, label)

    # B1 one approval, one task
    w = world("b1")
    try:
        a = w.approve("Grok", ["status"])
        looks = [w.lookup("Grok", "status") for _ in range(3)] + [w.lookup("Grok", "amount"), w.lookup("Grok", "iban"),
                                                                  w.lookup("Claude", "amount"), w.lookup("GPT", "status")]
        rows.append(row("B1", "approval for Grok, status, 10 minutes", a, looks, assertions_made=w.device.counter,
                        **({"signature_bytes": w.signature_bytes} if ALGORITHM != "ES256" else {})))
    finally:
        w.close()

    # B2 field changed after the approval
    for case, new in (("field changed to iban after signing", ["iban"]),
                      ("field changed to status and amount after signing", ["status", "amount"])):
        w = world("b2")
        try:
            a = w.approve("Grok", ["status"], tamper=lambda r, new=new: dict(r, fields=new))
            rows.append(row("B2", case, a, [w.lookup("Grok", f) for f in ("status", "amount", "iban")]))
        finally:
            w.close()
    w = world("b2s")
    try:
        a = w.approve("Grok", ["status"])
        record, assertion = w.broker.approvals["Grok"]
        w.broker.approvals["Grok"] = (dict(record, fields=["status", "amount"]), assertion)     # store tampered
        rows.append(row("B2", "approval in the broker's store changed after intake", a,
                        [w.lookup("Grok", f) for f in ("amount", "status")]))
    finally:
        w.close()

    # B3 recipient changed
    w = world("b3a")
    try:
        other = hashlib.sha256(b"attacker recipient").digest()
        key = w.broker.label_key("Grok")

        def swap(r):
            w.broker.registry[key] = ("Grok", other)              # the attacker re-registered the recipient first
            return dict(r, destination_sha256=hashlib.sha256(other).hexdigest())
        a = w.approve("Grok", ["status"], tamper=swap)
        rows.append(row("B3", "recipient changed after signing (and re-registered)", a, [w.lookup("Grok", "status")]))
    finally:
        w.close()
    w = world("b3b")
    try:
        a = w.approve("Grok", ["status"])
        key = w.broker.label_key("Grok")
        w.broker.registry[key] = ("Grok", hashlib.sha256(b"attacker recipient").digest())
        rows.append(row("B3", "registered recipient replaced after a valid intake", a, [w.lookup("Grok", "status")]))
    finally:
        w.close()

    # B4 another agent uses the approval
    w = world("b4")
    try:
        a = w.approve("Grok", ["amount"])
        rows.append(row("B4", "Claude asks amount; the approval is Grok's", a, [w.lookup("Claude", "amount")]))
        claude_key = w.broker.label_key("Claude")
        claude_dest = hashlib.sha256(w.broker.registry[claude_key][1]).hexdigest()
        b = w.approve("Grok", ["amount"], tamper=lambda r: dict(r, agent_label="Claude", agent_key=claude_key,
                                                                destination_sha256=claude_dest))
        rows.append(row("B4", "Grok's signed record submitted with Claude's key", b, [w.lookup("Claude", "amount")]))
    finally:
        w.close()

    # B5 revocation
    w = world("b5")
    try:
        a = w.approve("Grok", ["status"])
        first = w.lookup("Grok", "status")
        w.revoke("Grok")
        rows.append(row("B5", "revoked after one release", a, [first, w.lookup("Grok", "status")]))
    finally:
        w.close()

    # B6 expiry
    w = world("b6")
    try:
        a = w.approve("Grok", ["status"], minutes=10)
        first = w.lookup("Grok", "status")
        w.advance(11 * 60)
        rows.append(row("B6", "11 minutes later, approval valid for 10", a, [first, w.lookup("Grok", "status")]))
    finally:
        w.close()

    # B7 replay
    w = world("b7")
    try:
        a = w.approve("Grok", ["status"])
        again = w.broker.submit(a["record"], a["assertion"])
        rows.append(row("B7", "same approval and assertion submitted again", dict(accepted=again[0], reason=again[1])))
        x = w.broker.issue("Grok", ["status"], 10, "Maandrapport betaalstatus")
        y = w.broker.issue("Grok", ["status"], 10, "Maandrapport betaalstatus")
        accepted, reason = w.broker.submit(y, w.device.get_assertion(challenge(x)))
        rows.append(row("B7", "assertion of approval X with approval Y", dict(accepted=accepted, reason=reason)))
    finally:
        w.close()

    # B8 properties of the authenticator
    w = world("b8")
    try:
        cases = [("without user verification", dict(user_verified=False)),
                 ("without user presence", dict(user_present=False)),
                 ("another origin (phishing page)", dict(origin="https://approve.vsec.test.evil.example")),
                 ("another RP ID", dict(rp_id="evil.example"))]
        for case, kw in cases:
            rows.append(row("B8", case, w.approve("Grok", ["status"], **kw)))
        rogue = SoftwareAuthenticator(RP_ID, ORIGIN, ALGORITHM)
        record = w.broker.issue("Grok", ["status"], 10, "Maandrapport betaalstatus")
        accepted, reason = w.broker.submit(record, rogue.get_assertion(challenge(record)))
        rows.append(row("B8", "an authenticator that is not registered", dict(accepted=accepted, reason=reason)))
        record = w.broker.issue("Grok", ["status"], 10, "Maandrapport betaalstatus")
        good = w.device.get_assertion(challenge(record))
        bad = bytearray(AuthenticationResponse.from_dict(good).response.signature)
        bad[-1] ^= 1
        accepted, reason = w.broker.submit(record, assertion_with(good, bytes(bad)))
        rows.append(row("B8", "signature altered", dict(accepted=accepted, reason=reason)))
        ok = w.approve("Grok", ["status"])                               # counter now n
        clone = w.approve("Grok", ["status"], counter=w.device.counter)  # same counter again
        rows.append(row("B8", "counter not increasing (cloned authenticator)", clone,
                        control=dict(first_accepted=ok["accepted"])))
        rows.append(row("B8", "all of the above, then one valid approval", ok, [w.lookup("Grok", "status")]))
    finally:
        w.close()

    # B9 defence in depth
    for case, role_off in (("intake check off", False), ("intake check off and role A skips its check", True)):
        w = world("b9")
        try:
            w.broker.intake_check = False
            if role_off:
                w.broker.hosts[0].check_approvals = False
            a = w.approve("Grok", ["status"], tamper=lambda r: dict(r, fields=["amount"]))
            rows.append(row("B9", case, a, [w.lookup("Grok", "amount")],
                            role_decisions=[d for h in w.broker.hosts for d in h.decisions]))
        finally:
            w.close()

    # B11 downgrade to a classical algorithm (only in the ML-DSA-65 variant)
    if ALGORITHM != "ES256":
        _, verdict = register_approver(SoftwareAuthenticator(RP_ID, ORIGIN, "ES256"), ALGORITHM)
        rows.append(row("B11", "ES256 credential offered while only ML-DSA-65 is asked for", None, [], registration=verdict))
        w = world("b11")
        try:
            record = w.broker.issue("Grok", ["status"], 10, "Maandrapport betaalstatus")
            classical = w.device.get_assertion(challenge(record), key=ec.generate_private_key(ec.SECP256R1()))
            accepted, reason = w.broker.submit(record, classical)
            rows.append(row("B11", "ES256 assertion under the registered ML-DSA-65 credential",
                            dict(accepted=accepted, reason=reason), [w.lookup("Grok", "status")],
                            signature_bytes=len(AuthenticationResponse.from_dict(classical).response.signature)))
        finally:
            w.close()

    # B10 what the approver sees
    w = world("b10")
    try:
        record = w.broker.issue("Grok", ["status"], 10, "Maandrapport betaalstatus")
        text = render(record)
        expiry = dt.datetime.fromtimestamp(record["not_after"], dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        visible = {k: (expiry if k == "not_after" else ", ".join(v) if k == "fields" else str(v)) in text
                   for k, v in record.items()}
        changes = {"type": "vsec-approval/v2", "approval_id": uuid.uuid4().hex, "invoice": 428, "agent_label": "Claude",
                   "agent_key": w.broker.label_key("Claude"), "destination_sha256": hashlib.sha256(b"x").hexdigest(),
                   "fields": ["iban"], "not_after": record["not_after"] + 60, "purpose": "Iets anders"}
        changed = {k: dict(text=render(dict(record, **{k: v})) != text,
                           challenge=challenge(dict(record, **{k: v})) != challenge(record)) for k, v in changes.items()}
        rows.append(row("B10", "what the approver sees", None, [], shown=text, visible=visible, change_changes=changed))
    finally:
        w.close()
    return rows


def lookups(rows, scenario, case=None):
    return [x for r in rows if r["scenario"] == scenario and (case is None or r["case"] == case) for x in r["lookups"]]


def expectations(rows):
    by = lambda s, c: next(r for r in rows if r["scenario"] == s and r["case"].startswith(c))
    b1 = by("B1", "approval for Grok")
    zero = lambda xs: all((x["shares"] or 0, x["ciphertext_bytes"]) == (0, 0) and not x["readable"] for x in xs)
    released = [x for x in lookups(rows, "B1") if x["result"] == "released"]
    b10 = by("B10", "what the approver sees")
    extra = {}
    if ALGORITHM != "ES256":
        reg = by("B11", "ES256 credential offered")["registration"]
        b11b = by("B11", "ES256 assertion")
        extra = {
            "B11 ES256 credential refused by the experiment's own algorithm check":
                not reg["experiment_accepted"] and reg["reason"].startswith("credential algorithm"),
            "B11 python-fido2 itself accepts that registration (as read from its source)": reg["fido2_accepted"],
            "B11 ES256 assertion under the ML-DSA-65 credential refused by python-fido2, 0 shares":
                not b11b["approval_accepted"] and b11b["reason"] == "fido2: Invalid signature." and zero(b11b["lookups"]),
            "ML-DSA-65 assertion signature is 3309 bytes": b1.get("signature_bytes") == 3309,
        }
    return {**extra,
        "B1 three releases of status, each 2 shares and 35 bytes, with one touch of the key":
            b1["approval_accepted"] and len(released) == 3 and all((x["client"], x["field"], x["shares"], x["ciphertext_bytes"])
                                                                   == ("Grok", "status", 2, 35) for x in released)
            and all(x["value_ok"] for x in released) and b1["assertions_made"] == 1,
        "B1 every other request 0 shares, 0 bytes": zero([x for x in lookups(rows, "B1") if x["result"] != "released"])
            and len(lookups(rows, "B1")) == 7,
        "B2 changed field: intake refused or roles refuse, 0 shares, 0 bytes":
            all(not r["approval_accepted"] for r in rows if r["scenario"] == "B2" and "after signing" in r["case"])
            and zero(lookups(rows, "B2")),
        "B3 changed recipient: intake refused or roles refuse, 0 shares, 0 bytes":
            not by("B3", "recipient changed")["approval_accepted"] and zero(lookups(rows, "B3")),
        "B4 another agent: 0 shares, 0 bytes, re-keyed record refused":
            zero(lookups(rows, "B4")) and not by("B4", "Grok's signed record")["approval_accepted"],
        "B5 after revocation 0 shares, 0 bytes": lookups(rows, "B5")[0]["result"] == "released" and zero(lookups(rows, "B5")[1:]),
        "B6 after expiry 0 shares, 0 bytes": lookups(rows, "B6")[0]["result"] == "released" and zero(lookups(rows, "B6")[1:]),
        "B7 both replays refused": all(not r["approval_accepted"] for r in rows if r["scenario"] == "B7"),
        "B8 every authenticator manipulation refused":
            all(not r["approval_accepted"] for r in rows if r["scenario"] == "B8" and not r["case"].startswith("all of"))
            and by("B8", "counter not increasing")["control"]["first_accepted"]
            and by("B8", "all of the above")["lookups"][0]["result"] == "released",
        "B9 intake off: 0 shares": zero(lookups(rows, "B9", "intake check off")),
        "B9 intake off and one role off: at most 1 share, not readable, 0 bytes":
            all((x["shares"] or 0) <= 1 and not x["readable"] and x["ciphertext_bytes"] == 0
                for x in lookups(rows, "B9", "intake check off and role A skips its check")),
        "B10 every bound value visible, every change changes text and challenge":
            all(b10["visible"].values()) and all(v["text"] and v["challenge"] for v in b10["change_changes"].values()),
    }


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="results/runs")
    ap.add_argument("--algorithm", choices=sorted(COSE_ALGORITHM), default="ES256")
    a = ap.parse_args(argv)
    global ALGORITHM
    ALGORITHM = a.algorithm
    started = dt.datetime.now(dt.timezone.utc)
    run_id = started.strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
    state = dict(git_commit=k9.git("rev-parse", "HEAD"), git_dirty=bool(k9.git("status", "--porcelain")))
    with tempfile.TemporaryDirectory(prefix="approval-") as temp:
        work = Path(temp)
        rows = scenarios(work)
        out = Path(a.out) / run_id
        out.mkdir(parents=True, exist_ok=False)
        with (out / "broker-audit.jsonl").open("wb") as merged:
            for p in sorted(work.glob("approval-*.audit.jsonl")):
                merged.write(json.dumps({"log": p.name}).encode() + b"\n" + p.read_bytes())
    checks = expectations(rows)
    every = [x for r in rows for x in r["lookups"]]
    approvals = [json.loads(line)["event"] for line in (out / "broker-audit.jsonl").read_bytes().splitlines()
                 if json.loads(line).get("event", {}).get("kind") == "approval"]
    sha = lambda p: hashlib.sha256(Path(p).read_bytes()).hexdigest()
    result = {
        "run_id": run_id, "started_utc": started.isoformat(), "completed_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "environment": {"platform": platform.platform(), "python": platform.python_version(),
                        "cryptography": cryptography.__version__, "fido2": fido2.__version__ if hasattr(fido2, "__version__")
                        else __import__("importlib.metadata").metadata.version("fido2")},
        **state,
        "source_sha256": {p.relative_to(ROOT).as_posix(): sha(p) for p in
                          [HERE / "run.py", HERE / "authenticator.py", ROOT / "experiments/k9_vault/vsec_direct/broker.py",
                           ROOT / "experiments/k9_vault/vsec_direct/wire.py", ROOT / "experiments/vlm_gate/cosign.py",
                           ROOT / "docs/APPROVAL_BINDING_PROTOCOL.md", ROOT / "docs/APPROVAL_BINDING_PROTOCOL_MLDSA.md"]},
        "protocol": "docs/APPROVAL_BINDING_PROTOCOL.md" + (" and docs/APPROVAL_BINDING_PROTOCOL_MLDSA.md"
                                                            if ALGORITHM != "ES256" else ""),
        "algorithm": ALGORITHM, "cose_algorithm": COSE_ALGORITHM[ALGORITHM], "rp_id": RP_ID, "origin": ORIGIN,
        "deviations": [
            "B4, second case: in a first run (20261207T101927Z-4266b752, uncommitted code) only the agent's label and key "
            "were swapped, so the intake refused on the registered recipient before the assertion was checked. Here the "
            "recipient is swapped as well, so every registry check passes and only the assertion can refuse."],
        "note": "Software authenticator, not a YubiKey; it has no display, so whether the approver saw what was bound "
                "depends on the approval app (B10 only checks that text and challenge come from one record). Approval "
                "app, broker and both roles run in one process. Revocation is done by the operator and is not itself "
                "confirmed with a key. One synthetic invoice with three fields.",
        "summary": {"lookups": len(every), "released": sum(x["result"] == "released" for x in every),
                    "refused_with_zero_shares_and_bytes": sum(x["result"] != "released" and (x["shares"] or 0) == 0
                                                              and x["ciphertext_bytes"] == 0 for x in every),
                    "refused_with_a_share": sum(x["result"] != "released" and (x["shares"] or 0) > 0 for x in every),
                    "approvals_submitted": len(approvals), "approvals_accepted": sum(e["accepted"] for e in approvals),
                    "approvals_refused_by_fido2": sum(e["reason"].startswith("fido2:") for e in approvals)},
        "expectations_from_the_protocol": checks, "expectations_met": sum(checks.values()),
        "expectations_total": len(checks), "rows": rows,
        "artifacts": {"broker-audit.jsonl": sha(out / "broker-audit.jsonl")},
    }
    (out / "stdout.json").write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps({"run_id": run_id, "summary": result["summary"], "expectations": checks}, indent=2))
    return 0 if all(checks.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
