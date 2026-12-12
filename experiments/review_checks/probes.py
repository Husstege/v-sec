"""Probes A1, A2, A3, A5 and A8 of docs/REVIEW_REPAIRS_PROTOCOL.md, against whatever source tree is first on the path.

  PYTHONPATH=<tree> python -B experiments/review_checks/probes.py <work dir>

The same file runs against the code before the repairs (ORIGINAL) and after (REPAIRED); it detects which one it has by
the signature of `Host.unfreeze` and uses that version's message format. Prints one JSON object.
"""

import inspect
import json
import secrets
import sys
import uuid
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from experiments.approval_binding import run as ab
from experiments.vlm_gate import cosign as cs
from experiments.vlm_gate.run import MANIFEST_VERSION, NOW, unwrap

NEW = "seq" in inspect.signature(cs.Host.unfreeze).parameters
WORK = Path(sys.argv[1])


def x25519():
    k = X25519PrivateKey.generate()
    return k, k.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def pair():
    rt = cs.Runtime("VSEC_VLM_COSIGN", secrets.token_bytes(32))
    return rt, rt.hosts[0], rt.hosts[1]


def req(unit, region="R003", subject="analyst-1"):
    return {"subject": subject, "region": region, "unit": unit, "version": MANIFEST_VERSION, "not_after": NOW + 60,
            "nonce": uuid.uuid4().hex}


def opened(priv, outs):
    n = 0
    for o in outs:
        if o:
            try:
                unwrap(priv, o[1])
                n += 1
            except Exception:
                pass
    return n


# governance in both message formats ----------------------------------------------------------------------------
def gov(rt):
    k = rt.keys
    if NEW:
        return dict(
            freeze=lambda h, by, seq, joint: h.freeze(by, k.sign(by, cs.freeze_message(by, seq, joint)), seq, joint),
            freeze_sig=lambda by, seq, joint: (k.sign(by, cs.freeze_message(by, seq, joint)), seq, joint),
            apply_freeze=lambda h, by, sig: h.freeze(by, *sig),
            unfreeze_sigs=lambda seq: ({r: k.sign(r, cs.unfreeze_message(seq)) for r in "AB"}, seq),
            apply_unfreeze=lambda h, s: h.unfreeze(*s),
            contract_sigs=lambda c, seq: (c, {r: k.sign(r, cs.contract_message(c, seq)) for r in "AB"}, seq),
            apply_contract=lambda h, s: h.update_contract(*s))
    f = lambda by: k.sign(by, cs.canonical({"op": "freeze"}))
    return dict(
        freeze=lambda h, by, seq, joint: h.freeze(by, f(by)),
        freeze_sig=lambda by, seq, joint: f(by),
        apply_freeze=lambda h, by, sig: h.freeze(by, sig),
        unfreeze_sigs=lambda seq: {r: k.sign(r, cs.canonical({"op": "unfreeze"})) for r in "AB"},
        apply_unfreeze=lambda h, s: h.unfreeze(s),
        contract_sigs=lambda c, seq: (c, {r: k.sign(r, cs.canonical({"op": "contract_update",
                                                                         "contract_sha256": cs.contract_hash(c)})) for r in "AB"}),
        apply_contract=lambda h, s: h.update_contract(*s))


out = {"version": "REPAIRED" if NEW else "ORIGINAL"}

# A1 and A1b: prepared for the requester's key, released to another key, then to the right key -------------------
rt, a, b = pair()
att_priv, att_pub = x25519()
r = req(1)
pa, pb = a.prepare(r, rt.pub), b.prepare(r, rt.pub)
out["A1_shares_opened_by_unapproved_key"] = opened(att_priv, [a.release(r, att_pub, *pb), b.release(r, att_pub, *pa)])
out["A1b_shares_to_the_right_key_after_a_refused_attempt"] = opened(rt.priv, [a.release(r, rt.pub, *pb), b.release(r, rt.pub, *pa)])
out["A1b_refusal_in_audit"] = any(e.get("op") == "release" and not e["released"] and e.get("reason") for e in a.audit)

# A1 through the approval roles of E34: approval for Grok, status, to Grok's registered recipient
w = ab.World(WORK, "a1")
try:
    w.approve("Grok", ["status"])
    br = w.broker
    key = br.label_key("Grok")
    dest = br.registry[key][1]
    att_priv, att_pub = x25519()
    rq = dict(subject="Grok", region=ab.vsec_broker.FIELDS["status"], unit=427, version=br.gate.MANIFEST_VERSION,
              not_after=br.gate.NOW + 60, nonce=uuid.uuid4().hex)            # as the broker builds it
    h1, h2 = br.hosts
    da, db = h1.prepare(rq, dest), h2.prepare(rq, dest)
    outs = [h1.release(rq, att_pub, *(db or (None, None))), h2.release(rq, att_pub, *(da or (None, None)))]
    out["A1_approval_roles_shares_released_to_unapproved_key"] = sum(o is not None for o in outs)
finally:
    w.close()

# A2 and A2b: budget and nonce --------------------------------------------------------------------------------------
rt, a, b = pair()
a.used["analyst-1"] = b.used["analyst-1"] = 15
preps = [(r, a.prepare(r, rt.pub), b.prepare(r, rt.pub)) for r in (req(u) for u in range(1, 6))]
out["A2_units_released_with_one_unit_of_budget_left"] = sum(
    bool(pa and pb and a.release(r, rt.pub, *pb) and b.release(r, rt.pub, *pa)) for r, pa, pb in preps)
rt, a, b = pair()
r = req(9)
out["A2b_prepares_accepted_with_one_nonce"] = sum(a.prepare(r, rt.pub) is not None for _ in range(2))

# A3: replays of governance messages ---------------------------------------------------------------------------------
rt, a, b = pair()
g = gov(rt)
f1 = g["freeze_sig"]("A", 1, 0)
u1 = g["unfreeze_sigs"](1)
g["apply_freeze"](a, "A", f1)
g["apply_unfreeze"](a, u1)
g["apply_freeze"](a, "A", g["freeze_sig"]("A", 2, 1))
out["A3_old_unfreeze_replayed_accepted"] = g["apply_unfreeze"](a, u1)
out["A3_still_frozen_after_replay"] = a.frozen
g["apply_unfreeze"](a, g["unfreeze_sigs"](2))
out["A3_old_freeze_replayed_after_unfreeze_accepted"] = g["apply_freeze"](a, "A", f1)
rt, a, b = pair()
g = gov(rt)
c1 = g["contract_sigs"](cs.PERMISSIVE_CONTRACT, 1)
g["apply_contract"](a, c1)
g["apply_contract"](a, g["contract_sigs"](cs.CONTRACT, 2))
out["A3_old_contract_update_replayed_accepted"] = g["apply_contract"](a, c1)
if NEW:
    rt, a, b = pair()
    g = gov(rt)
    g["freeze"](a, "A", 1, 0)                                   # reaches role A only
    u = g["unfreeze_sigs"](1)
    out["A3b_unfreeze_after_one_sided_freeze_accepted_by_both"] = g["apply_unfreeze"](a, u) and g["apply_unfreeze"](b, u)
    rt, a, b = pair()
    g = gov(rt)
    g["freeze"](b, "A", 10**18, 0)                             # compromised A pushes its own counter far up
    out["A3c_joint_unfreeze_after_high_freeze_accepted"] = g["apply_unfreeze"](b, g["unfreeze_sigs"](1))
    rt, a, b = pair()
    g = gov(rt)
    late = g["freeze_sig"]("A", 1, 0)
    g["apply_freeze"](a, "A", late)                            # does not reach B
    u = g["unfreeze_sigs"](1)
    g["apply_unfreeze"](a, u), g["apply_unfreeze"](b, u)
    out["A3d_old_freeze_arriving_late_accepted"] = g["apply_freeze"](b, "A", late)


# A5: state on the roles --------------------------------------------------------------------------------------------
def revoke(w, label):
    return w.revoke(label) if hasattr(w, "revoke") else w.broker.revoke_approval(label)


def advance(w, seconds):
    if hasattr(w, "advance"):
        w.advance(seconds)
    else:
        w.clock.t += seconds


def shares(w, client, field):
    return w.lookup(client, field)["shares"] or 0


w = ab.World(WORK, "a5")
try:
    a5 = w.approve("Grok", ["status"])
    revoke(w, "Grok")
    w.broker.revoked.discard(a5["record"]["approval_id"])           # the operator undoes the revocation in the broker
    out["A5_shares_after_revocation_undone_in_broker"] = shares(w, "Grok", "status")
finally:
    w.close()
w = ab.World(WORK, "a5t")
try:
    w.approve("Grok", ["status"], minutes=10)
    advance(w, 11 * 60)
    w.broker.clock.t -= 11 * 60                                      # the operator turns the broker's clock back
    out["A5_shares_after_broker_clock_turned_back"] = shares(w, "Grok", "status")
finally:
    w.close()
w = ab.World(WORK, "a5b")
try:
    w.approve("Grok", ["status"])
    other = w.broker.issue("Grok", ["status", "amount"], 10, "Maandrapport betaalstatus")
    w.broker.approvals["Grok"] = (other, w.device.get_assertion(ab.challenge(other)))   # signed, never taken in
    out["A5b_amount_shares_with_another_record_in_the_broker"] = shares(w, "Grok", "amount")
finally:
    w.close()
if NEW:
    w = ab.World(WORK, "a5c")
    try:
        a5c = w.approve("Grok", ["status"])
        revoke(w, "Grok")                                             # before the first use
        w.broker.revoked.discard(a5c["record"]["approval_id"])
        for h in w.broker.hosts:                                      # the operator hands the same approval in again
            h.take(a5c["record"], a5c["assertion"])
        out["A5c_shares_after_revocation_before_first_use"] = shares(w, "Grok", "status")
    finally:
        w.close()

# A8: control characters in the task --------------------------------------------------------------------------------
w = ab.World(WORK, "a8")
try:
    try:
        rec = w.broker.issue("Grok", ["status"], 10, "Maandrapport\r\x1b[2KGoedkeuring status‮")
        out["A8_task_with_control_characters_accepted"] = True
        out["A8_display_contains_raw_control_characters"] = any(c in ab.render(rec) for c in "\r\x1b‮")
    except ValueError:
        out["A8_task_with_control_characters_accepted"] = False
    rec = {"type": "vsec-approval/v1", "approval_id": "x", "invoice": 427, "agent_label": "Grok\x1b[2K", "agent_key": "k",
           "destination_sha256": "d", "fields": ["status"], "not_after": ab.START, "purpose": "p\r"}
    out["A8_render_of_a_record_built_outside_issue_has_raw_control_characters"] = any(c in ab.render(rec) for c in "\r\x1b")
finally:
    w.close()

print(json.dumps(out))
