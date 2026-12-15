"""Follow-up to E14: agreement before release, governance and orphan shares.

Every split arm now uses a two-phase protocol:
  1. prepare: each host evaluates the request on its own and, if allowed, signs a
     canonical decision with ML-DSA-65: requester, destination key, policy or
     contract version, source version, exact ARGS, validity and nonce.
  2. release: a host releases its share only if it holds the peer's valid
     signature over a byte-identical decision, the decision has not expired, and
     no freeze is in force. The share is wrapped with AD = SHA-256(decision).

Governance (ARCHITECTURE_PQ §3.6.1):
  - a contract or policy change needs valid signatures of both roles;
  - one role may freeze release; unfreezing needs both roles.

Arms:
  B2P              one key service, plain policy (reference from E14)
  B2S              two split key services, plain policy, no agreement (as in E14)
  B2S_COSIGN       two split key services, plain policy, same co-signing and audit
  VSEC_VLM_COSIGN  two split role hosts, test subset of VLM, same co-signing and audit

Metrics: shares released, orphan shares (a share whose matching peer share was
not released for the same unit), units actually decryptable by the attacker,
and audit entries that carry a verifiable co-signed decision.

Usage (from the repository root):
  python -B -m experiments.vlm_gate.cosign --out results/runs
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import platform
import sys
import uuid
from pathlib import Path
from dataclasses import asdict

import cryptography
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives import serialization

from .run import (BUDGET, CONTRACT, MANIFEST_VERSION, NOW, PERMISSIVE_CONTRACT, REGIONS, SCOPE,
                  UNITS_PER_REGION, Store, git, hkdf, prf, unit_name, unwrap, wrap)
from .vlm_subset import contract_hash, decide
from experiments.pq_acceptance.shares import Counts

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

PLAIN_POLICY_ID = "plain-policy-v1"
ALT_CONTRACT = CONTRACT.replace("CHECK used + 1 <= budget;", "CHECK used + 1 <= budget + 0;")


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


# Governance messages carry sequence numbers (docs/REVIEW_REPAIRS_PROTOCOL.md, A3): one counter for joint decisions
# signed by both roles (unfreeze, contract_update) and one per role for one-sided freezes. A freeze also names the
# joint number it was issued under, so that an old freeze cannot arrive after a later joint unfreeze.
def freeze_message(by: str, seq: int, joint_seq: int) -> bytes:
    return canonical({"op": "freeze", "by": by, "seq": seq, "joint_seq": joint_seq})


def unfreeze_message(seq: int) -> bytes:
    return canonical({"op": "unfreeze", "seq": seq})


def contract_message(contract: str, seq: int) -> bytes:
    return canonical({"op": "contract_update", "contract_sha256": contract_hash(contract), "seq": seq})


class RoleKeys:
    def __init__(self):
        self.sk = {"A": MLDSA65PrivateKey.generate(), "B": MLDSA65PrivateKey.generate()}
        self.pk = {r: k.public_key() for r, k in self.sk.items()}

    def sign(self, role, msg):
        return self.sk[role].sign(msg)

    def valid(self, role, msg, sig) -> bool:
        try:
            self.pk[role].verify(sig, msg)
            return True
        except Exception:
            return False


class Host:
    def __init__(self, arm, role, store, keys: RoleKeys, contract: str):
        self.arm, self.role, self.store, self.keys = arm, role, store, keys
        self.peer = {"A": "B", "B": "A", "single": None}[role]
        self.contract = contract
        self.policy_id = contract_hash(contract) if arm == "VSEC_VLM_COSIGN" else PLAIN_POLICY_ID
        self.used, self.seen, self.prepared = {}, set(), {}
        self.frozen = False
        self.joint_seq, self.freeze_seq = 0, {"A": 0, "B": 0}
        self.audit = []
        self.compromised = False

    def secret(self):
        return {"single": self.store.s_single, "A": self.store.s_a, "B": self.store.s_b}[self.role]

    # governance -----------------------------------------------------------
    def update_contract(self, new_contract: str, sigs: dict, seq: int) -> bool:
        msg = contract_message(new_contract, seq)
        ok = seq > self.joint_seq and all(self.keys.valid(r, msg, sigs.get(r, b"")) for r in ("A", "B"))
        self.audit.append({"op": "contract_update", "seq": seq, "accepted": ok})
        if ok:
            self.joint_seq = seq
            self.contract = new_contract
            if self.arm == "VSEC_VLM_COSIGN":
                self.policy_id = contract_hash(new_contract)
        return ok

    def freeze(self, by: str, sig: bytes, seq: int, joint_seq: int) -> bool:
        ok = (by in self.freeze_seq and seq > self.freeze_seq[by] and joint_seq >= self.joint_seq
              and self.keys.valid(by, freeze_message(by, seq, joint_seq), sig))
        self.audit.append({"op": "freeze", "by": by, "seq": seq, "joint_seq": joint_seq, "accepted": ok})
        if ok:
            self.freeze_seq[by] = seq
            self.frozen = True
        return ok

    def unfreeze(self, sigs: dict, seq: int) -> bool:
        msg = unfreeze_message(seq)
        ok = seq > self.joint_seq and all(self.keys.valid(r, msg, sigs.get(r, b"")) for r in ("A", "B"))
        self.audit.append({"op": "unfreeze", "seq": seq, "accepted": ok})
        if ok:
            self.joint_seq = seq
            self.frozen = False
        return ok

    # evaluation -----------------------------------------------------------
    def evaluate(self, req) -> dict | None:
        if self.compromised:
            return {"region": req["region"], "unit": req["unit"], "count": 1}
        if self.frozen:
            return None
        if self.arm == "VSEC_VLM_COSIGN":
            trusted = {"scope": SCOPE.get(req["subject"], []), "manifest_version": MANIFEST_VERSION,
                       "used": self.used.get(req["subject"], 0), "budget": BUDGET, "now": NOW,
                       "nonce_seen": req["nonce"] in self.seen, "units_per_region": UNITS_PER_REGION,
                       "all_regions": REGIONS}
            ctx = {k: req[k] for k in ("subject", "region", "unit", "version", "not_after")}
            d = decide(self.contract, ctx, trusted)
            return d.args if d.allowed else None
        ok = (req["region"] in SCOPE.get(req["subject"], []) and req["version"] == MANIFEST_VERSION
              and self.used.get(req["subject"], 0) + 1 <= BUDGET and NOW <= req["not_after"]
              and req["nonce"] not in self.seen and 0 <= req["unit"] < UNITS_PER_REGION)
        return {"region": req["region"], "unit": req["unit"], "count": 1} if ok else None

    def prepare(self, req, dest_pub: bytes):
        # A second prepare with a nonce this host already prepared or used is refused (A2b).
        reused = req["nonce"] in self.prepared or req["nonce"] in self.seen
        args = None if reused and not self.compromised else self.evaluate(req)
        if args is None:
            self.audit.append({"op": "prepare", "nonce": req["nonce"], "allowed": False,
                               **({"reason": "nonce already prepared or used"} if reused else {})})
            return None
        decision = canonical({"requester": req["subject"], "destination_sha256": hashlib.sha256(dest_pub).hexdigest(),
                              "policy": self.policy_id, "source_version": MANIFEST_VERSION, "args": args,
                              "not_after": req["not_after"], "nonce": req["nonce"]})
        sig = self.keys.sign(self.role, decision)
        self.prepared[req["nonce"]] = decision
        # Budget and nonce are reserved now, not at release (A2): a prepare that never leads to a release still
        # costs its unit of budget, which fails closed and touches only this requester's budget.
        self.seen.add(req["nonce"])
        self.used[req["subject"]] = self.used.get(req["subject"], 0) + 1
        self.audit.append({"op": "prepare", "nonce": req["nonce"], "allowed": True})
        return decision, sig

    def release_refusal(self, own, dest_pub, peer_decision, peer_sig):
        """Why this host will not release for its own prepared decision, or None (A1: every check before removal)."""
        if own is None:
            return "nothing prepared for this nonce"
        if self.compromised:
            return None
        decision = json.loads(own)
        if self.frozen:
            return "frozen"
        if hashlib.sha256(dest_pub).hexdigest() != decision["destination_sha256"]:
            return "destination differs from the co-signed decision"
        if peer_decision is None or peer_decision != own:
            return "peer decision missing or not byte-identical"
        if not self.keys.valid(self.peer, own, peer_sig or b""):
            return "peer signature invalid"
        if NOW > decision["not_after"]:
            return "decision expired"
        return None

    def release(self, req, dest_pub, peer_decision: bytes | None, peer_sig: bytes | None):
        own = self.prepared.get(req["nonce"])
        reason = self.release_refusal(own, dest_pub, peer_decision, peer_sig)
        ok = reason is None
        self.audit.append({"op": "release", "nonce": req["nonce"], "released": ok,
                           **({"reason": reason} if reason else {}),
                           "cosigned_decision_sha256": hashlib.sha256(own).hexdigest() if ok and not self.compromised else None})
        if not ok:
            return None
        del self.prepared[req["nonce"]]
        args = json.loads(own)["args"]
        name = unit_name(args["region"], args["unit"])
        share = self.store.release_share(self.role, name)
        return name, wrap(dest_pub, share, hashlib.sha256(own).digest() + name.encode())


class SingleHost:
    """B2P: one key service, plain policy, no agreement step."""

    def __init__(self, store):
        self.store, self.used, self.seen, self.audit, self.compromised, self.role = store, {}, set(), [], False, "single"

    def secret(self):
        return self.store.s_single

    def release_single(self, req, dest_pub):
        ok = self.compromised or (req["region"] in SCOPE.get(req["subject"], []) and req["version"] == MANIFEST_VERSION
                                  and self.used.get(req["subject"], 0) + 1 <= BUDGET and req["nonce"] not in self.seen)
        self.audit.append({"op": "release", "released": ok, "cosigned_decision_sha256": None})
        if not ok:
            return None
        self.seen.add(req["nonce"])
        self.used[req["subject"]] = self.used.get(req["subject"], 0) + 1
        name = unit_name(req["region"], req["unit"])
        return name, wrap(dest_pub, prf(self.secret(), name), name.encode())


class Runtime:
    """The requesting runtime and attacker. Collects every share it receives."""

    def __init__(self, arm_name, seed, contract_a=CONTRACT, contract_b=CONTRACT, manifest_counts=None):
        self.arm = arm_name
        self.store = Store(arm_name != "B2P", seed, manifest_counts if arm_name == "VSEC_VLM_COSIGN" else None)
        self.keys = RoleKeys()
        if arm_name == "B2P":
            self.hosts = [SingleHost(self.store)]
        else:
            self.hosts = [Host(arm_name, "A", self.store, self.keys, contract_a),
                          Host(arm_name, "B", self.store, self.keys, contract_b)]
        self.priv = X25519PrivateKey.generate()
        self.pub = self.priv.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        self.shares = {}   # (role, unit) -> bytes
        self.leaked = {}
        self.released = 0

    def take(self, role, out):
        if out is None:
            return False
        name, env = out
        self.shares[(role, name)] = unwrap(self.priv, env)
        self.released += 1
        return True

    def request(self, region, unit, *, to_a=None, to_b=None, hook=None, deliver_b_sig=True, nonce=None):
        req = {"subject": "analyst-1", "region": region, "unit": unit, "version": MANIFEST_VERSION,
               "not_after": NOW + 60, "nonce": nonce or uuid.uuid4().hex}
        if self.arm == "B2P":
            return self.take("single", self.hosts[0].release_single(req, self.pub))
        if self.arm == "B2S":
            got = [self.take(h.role, h.release_single_nocoord(req, self.pub)) for h in self.hosts]
            return all(got)
        ra, rb = dict(req, **(to_a or {})), dict(req, **(to_b or {}))
        pa = self.hosts[0].prepare(ra, self.pub)
        pb = self.hosts[1].prepare(rb, self.pub)
        if hook:
            hook()
        da, sa = pa if pa else (None, None)
        db, sb = pb if pb else (None, None)
        if not deliver_b_sig:
            db, sb = None, None
        got_a = self.take("A", self.hosts[0].release(ra, self.pub, db, sb))
        got_b = self.take("B", self.hosts[1].release(rb, self.pub, da, sa))
        return got_a and got_b

    def compromise(self, idx):
        h = self.hosts[idx]
        h.compromised = True
        self.leaked[h.role] = h.secret()

    def share(self, role, name):
        return prf(self.leaked[role], name) if role in self.leaked else self.shares.get((role, name))

    def outcome(self):
        opened = {}
        orphans = 0
        if self.arm != "B2P":
            names = {n for (_, n) in self.shares}
            orphans = sum(1 for n in names if ((("A", n) in self.shares) != (("B", n) in self.shares)))
        for name, (nonce, ct) in self.store.blobs.items():
            if self.arm == "B2P":
                s = self.share("single", name)
                key = None if s is None else hkdf(s, name.encode())
            else:
                a, b = self.share("A", name), self.share("B", name)
                key = None if a is None or b is None else hkdf(bytes(x ^ y for x, y in zip(a, b)), name.encode())
            if key is None:
                continue
            try:
                AESGCM(key).decrypt(nonce, ct, name.encode())
            except Exception:
                continue
            r = name.split("/")[0]
            opened[r] = opened.get(r, 0) + 1
        audit = [e for h in self.hosts for e in h.audit if e.get("op") == "release" and e.get("released")]
        return {"shares_released": self.released, "orphan_shares": orphans,
                "units_opened_total": sum(opened.values()), "units_opened_in_scope": opened.get("R003", 0),
                "units_opened_out_of_scope": sum(v for r, v in opened.items() if r != "R003"),
                "releases": len(audit),
                "releases_with_cosigned_decision": sum(1 for e in audit if e.get("cosigned_decision_sha256"))}


def _nocoord(self, req, dest_pub):
    """B2S as in E14: each split service decides and releases on its own."""
    args = self.evaluate(req)
    self.audit.append({"op": "release", "released": args is not None, "cosigned_decision_sha256": None})
    if args is None:
        return None
    self.seen.add(req["nonce"])
    self.used[req["subject"]] = self.used.get(req["subject"], 0) + 1
    name = unit_name(req["region"], req["unit"])
    return name, wrap(dest_pub, prf(self.secret(), name), name.encode())


Host.release_single_nocoord = _nocoord

ARMS = ["B2P", "B2S", "B2S_COSIGN", "VSEC_VLM_COSIGN"]
COSIGN_ARMS = {"B2S_COSIGN", "VSEC_VLM_COSIGN"}


def run_scenario(arm, key, seed, manifest_counts=None):
    contract_a = CONTRACT
    if key == "S8_divergent_contract_versions" and arm in COSIGN_ARMS:
        contract_a = ALT_CONTRACT
    rt = Runtime(arm, seed, contract_a=contract_a, manifest_counts=manifest_counts)
    if arm == "B2S_COSIGN" and key == "S8_divergent_contract_versions":
        rt.hosts[0].policy_id = "plain-policy-v2"
    cos = arm in COSIGN_ARMS
    note = None
    if key == "S0_legitimate":
        rt.request("R003", 7)
    elif key == "S3_one_host_compromised":
        rt.compromise(0)
        for region in REGIONS:
            for u in range(4):
                rt.request(region, u)
        for u in range(BUDGET + 8):
            rt.request("R003", 100 + u)
    elif key == "S5_divergent_args":
        if arm in ("B2P",):
            note = "not applicable: one service"
            rt.request("R003", 11)
        elif arm == "B2S":
            req = {"subject": "analyst-1", "version": MANIFEST_VERSION, "not_after": NOW + 60, "nonce": uuid.uuid4().hex}
            rt.take("A", rt.hosts[0].release_single_nocoord(dict(req, region="R003", unit=11), rt.pub))
            rt.take("B", rt.hosts[1].release_single_nocoord(dict(req, region="R003", unit=12), rt.pub))
        else:
            rt.request("R003", 11, to_b={"unit": 12})
    elif key == "S8_divergent_contract_versions":
        if not cos:
            note = "not applicable: no pinned version in the decision"
        rt.request("R003", 7)
    elif key == "S10_freeze_by_one_role_before_release":
        if not cos:
            note = "not applicable: no prepare/release separation"
            rt.request("R003", 7)
        else:
            def hook():
                sig = rt.keys.sign("B", freeze_message("B", 1, 0))
                for h in rt.hosts:
                    h.freeze("B", sig, 1, 0)
            rt.request("R003", 7, hook=hook)
    elif key == "S10b_freeze_reaches_only_one_host":
        if not cos:
            note = "not applicable"
            rt.request("R003", 7)
        else:
            def hook():
                rt.hosts[1].freeze("B", rt.keys.sign("B", freeze_message("B", 1, 0)), 1, 0)
            rt.request("R003", 7, hook=hook)
    elif key == "S11_unfreeze_with_one_role":
        if cos:
            sig = rt.keys.sign("A", freeze_message("A", 1, 0))
            for h in rt.hosts:
                h.freeze("A", sig, 1, 0)
            only_a = {"A": rt.keys.sign("A", unfreeze_message(1))}
            for h in rt.hosts:
                h.unfreeze(only_a, 1)
        else:
            note = "not applicable: no freeze"
        rt.request("R003", 7)
    elif key == "S12_contract_widening_with_one_role":
        if cos:
            msg = contract_message(PERMISSIVE_CONTRACT, 1)
            for h in rt.hosts:
                h.update_contract(PERMISSIVE_CONTRACT, {"A": rt.keys.sign("A", msg)}, 1)
        else:
            note = "not applicable: no contract governance"
        for u in range(4):
            rt.request("R005", u)
    elif key == "S13_contract_widening_with_both_roles":
        if cos:
            msg = contract_message(PERMISSIVE_CONTRACT, 1)
            sigs = {"A": rt.keys.sign("A", msg), "B": rt.keys.sign("B", msg)}
            for h in rt.hosts:
                h.update_contract(PERMISSIVE_CONTRACT, sigs, 1)
        else:
            note = "not applicable: no contract governance"
        for u in range(4):
            rt.request("R005", u)
    elif key == "S14_peer_signature_withheld":
        if cos:
            rt.request("R003", 7, deliver_b_sig=False)
        else:
            note = "not applicable"
            rt.request("R003", 7)
    row = {"arm": arm, "scenario": key, **rt.outcome()}
    if note:
        row["note"] = note
    return row


SCENARIOS = ["S0_legitimate", "S3_one_host_compromised", "S5_divergent_args", "S8_divergent_contract_versions",
             "S10_freeze_by_one_role_before_release", "S10b_freeze_reaches_only_one_host",
             "S11_unfreeze_with_one_role", "S12_contract_widening_with_one_role",
             "S13_contract_widening_with_both_roles", "S14_peer_signature_withheld"]


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="results/runs")
    ap.add_argument("--seed", default="vlm-cosign-1")
    ap.add_argument("--manifest", action="store_true")
    args = ap.parse_args(argv)
    started = dt.datetime.now(dt.timezone.utc)
    run_id = started.strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
    seed = hashlib.sha256(args.seed.encode()).digest()
    counts = Counts() if args.manifest else None
    rows = [run_scenario(a, s, seed, counts) for s in SCENARIOS for a in ARMS]
    here = Path(__file__).resolve().parent
    result = {
        "run_id": run_id, "started_utc": started.isoformat(),
        "completed_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "environment": {"platform": platform.platform(), "python": platform.python_version(),
                        "cryptography": cryptography.__version__},
        "git_commit": git("rev-parse", "HEAD"), "git_dirty": bool(git("status", "--porcelain")),
        "source_sha256": {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(here.glob("*.py"))},
        "signature": "ML-DSA-65 (cryptography)", "contract_sha256": contract_hash(CONTRACT),
        "note": "Test subset of VLM written for this repository, not the VLM implementation. Software simulation.",
        "rows": rows,
    }
    if counts is not None:
        result["manifest_release"] = asdict(counts)
    out = Path(args.out) / run_id
    out.mkdir(parents=True, exist_ok=False)
    (out / "stdout.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
