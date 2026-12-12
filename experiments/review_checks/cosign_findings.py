# Proof of concept against the code BEFORE the repairs (commit d06e761); the governance calls use that version's
# message format. experiments/review_checks/probes.py runs against both versions.
# Run on d06e761: python -B -m experiments.review_checks.cosign_findings
"""Proofs of concept for Gemini's findings A1, A2, A3 against experiments/vlm_gate/cosign.py (unchanged)."""
import secrets, uuid, json
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from experiments.vlm_gate import cosign as cs
from experiments.vlm_gate.run import unwrap, MANIFEST_VERSION, NOW

def pair():
    rt = cs.Runtime("VSEC_VLM_COSIGN", secrets.token_bytes(32))
    return rt, rt.hosts[0], rt.hosts[1]

def req(unit, region="R003"):
    return {"subject": "analyst-1", "region": region, "unit": unit, "version": MANIFEST_VERSION,
            "not_after": NOW + 60, "nonce": uuid.uuid4().hex}

def x25519():
    k = X25519PrivateKey.generate()
    return k, k.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)

out = {}
# A1: both roles prepare for the legitimate destination, release is asked for another key
rt, a, b = pair()
att_priv, att_pub = x25519()
r = req(1)
pa, pb = a.prepare(r, rt.pub), b.prepare(r, rt.pub)
ea, eb = a.release(r, att_pub, *pb), b.release(r, att_pub, *pa)
opened = 0
for e in (ea, eb):
    if e:
        try: unwrap(att_priv, e[1]); opened += 1
        except Exception: pass
out["A1_shares_opened_by_unapproved_key"] = opened

# A2: budget 16, used 15; five prepares before any release
rt, a, b = pair()
a.used["analyst-1"] = b.used["analyst-1"] = 15
reqs = [req(u) for u in range(1, 6)]
preps = [(r, a.prepare(r, rt.pub), b.prepare(r, rt.pub)) for r in reqs]
released = sum(bool(pa and pb and a.release(r, rt.pub, *pb) and b.release(r, rt.pub, *pa)) for r, pa, pb in preps)
out["A2_units_released_with_one_unit_of_budget_left"] = released
out["A2_used_after"] = a.used["analyst-1"]

# A3: replay of an earlier unfreeze after a new freeze
rt, a, b = pair()
keys = rt.keys
f = keys.sign("A", cs.canonical({"op": "freeze"}))
u = {r_: keys.sign(r_, cs.canonical({"op": "unfreeze"})) for r_ in ("A", "B")}
a.freeze("A", f); a.unfreeze(u); a.freeze("A", f)
out["A3_frozen_before_replay"] = a.frozen
out["A3_replayed_unfreeze_accepted"] = a.unfreeze(u)
out["A3_frozen_after_replay"] = a.frozen
print(json.dumps(out, indent=1))
