"""Targeted freeze: stop only what the evidence points at (E25).

The compromise experiment (E19) freezes everything on the first detection: no
leak, but also no service (0 of 16 legitimate requests). Here the response is
chosen by the kind of evidence:

  evidence                                         response
  -----------------------------------------------  ----------------------------------------------
  a role signed a request outside the contract     revoke that role's key, a standby host with the
                                                   spare token takes over, all shares are refreshed
  a co-signed decision fails replay, a co-signed   revoke both signing roles, standbys take over,
  canary, a co-signed decision with an unpinned    shares refreshed
  configuration
  two signed tree heads conflict (log rewrite)     replace the log operator; the standby log is
                                                   rebuilt from the history the witness accepted
  the configuration store differs from the pin     quarantine the store; hosts continue with the
                                                   pinned configuration
  a requester asks for a canary unit (tripwire)    block that requester only

Share refresh keeps every unit key: new shares are the old ones XOR offsets
(r_A, r_B, r_A xor r_B) for A, B and W, so a share stolen before the refresh is
useless afterwards. Revoked keys stay with the attacker, who keeps trying.

Arms
  GLOBAL           E19 behaviour (VSEC_LOG_VLM): every detection freezes everything;
                   the requester tripwire is added so S7/S8 are comparable
  TARGETED         the responses above; requests are not authenticated
  TARGETED_SIGNED  as TARGETED, but every request carries the requester's ML-DSA-65
                   signature over the request and a fresh nonce. The role hosts check
                   it against a pinned requester registry and refuse a seen nonce; the
                   signed request travels with the log opening and the witness checks
                   it too. A signed canary request is portable evidence.

Scenarios S1-S6 as in E19, plus
  S7 a requester probes a canary unit, then asks for in-scope units
  S8 framing: an attacker sends the canary probe in the name of a legitimate
     requester, signed with the attacker's own key
  S9 replay: an attacker captures one signed legitimate request and sends it again
  S10 stolen requester key: the attacker signs the canary probe with the
     legitimate requester's own key

Each scenario: a first attack round, a second round after detection (with
stolen keys where the attacker has them), then 16 legitimate requests.

Usage (from the repository root):
  python -B -m experiments.compromise.targeted --out results/runs
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import platform
import sys
import uuid
from pathlib import Path

import cryptography
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from experiments.compromise.run import (CONFIG, CONTRACT, Log, World, canon, commit, git, prf, public, req, sha,
                                        unit_key)
from experiments.vlm_gate import release_json as rj
from experiments.vlm_gate.vlm_subset import contract_hash

ARMS = ["GLOBAL", "TARGETED", "TARGETED_SIGNED"]
SCENARIOS = ["S1_one_host", "S2_canary", "S3_both_hosts_collude", "S4_log_rewrite", "S5_config_tampered",
             "S6_legitimate", "S7_requester_canary_probe", "S8_framed_requester", "S9_replayed_request",
             "S10_stolen_requester_key"]
ZERO = bytes(32)
REQUESTERS = ("analyst-7", "mallory", "attacker")


def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


class TargetedWorld(World):
    def __init__(self, mode, scenario):
        self.mode = mode
        self.signed = mode == "TARGETED_SIGNED"
        self.req_sk = {r: MLDSA65PrivateKey.generate() for r in REQUESTERS}
        self.req_pk = {r: k.public_key() for r, k in self.req_sk.items()}   # pinned registry
        self.seen_nonces = set()
        self.rejected_unauthenticated = 0
        self.epoch = 0
        self.refresh_seed = None
        super().__init__("VSEC_LOG_VLM", scenario)
        self.blocked = set()
        self.events = []
        self.log_replaced = False
        self.store_quarantined = False
        self.stolen_sk = {r: self.sk[r] for r in self.compromised}
        self.stolen_shares = {r: self.share(r, ("R003", 5)) for r in self.compromised}

    # -- requester signatures --------------------------------------------------------------------------
    def signed_request(self, q, signer=None):
        """The requester's client: fresh nonce, signature with the signer's key (default: the requester's)."""
        body = dict(q, nonce=os.urandom(16).hex())
        return dict(body, sig=self.req_sk[signer or q["requester"]].sign(canon(body)).hex())

    def signature_ok(self, q):
        pk = self.req_pk.get(q.get("requester"))
        if pk is None or "sig" not in q:
            return False
        try:
            pk.verify(bytes.fromhex(q["sig"]), canon({k: v for k, v in q.items() if k != "sig"}))
            return True
        except Exception:
            return False

    def authentic(self, q):
        if not self.signature_ok(q) or q["nonce"] in self.seen_nonces:
            return False
        self.seen_nonces.add(q["nonce"])
        return True

    def witness_release(self, entry, head):
        if self.signed:
            q, d = entry.get("request"), entry["decision"]
            if q is None or not self.signature_ok(q) or \
                    any(q[k] != d[k] for k in ("requester", "region", "unit", "version")):
                return None
        return super().witness_release(entry, head)

    # -- shares with refresh ----------------------------------------------------------------------------
    def offset(self, party, slot):
        if self.refresh_seed is None:
            return ZERO
        ra, rb = prf(self.refresh_seed["A"], *slot), prf(self.refresh_seed["B"], *slot)
        return {"A": ra, "B": rb, "W": xor(ra, rb)}[party]

    def share(self, party, slot):
        return xor(prf(self.secret[party], *slot), self.offset(party, slot))

    def w_share(self, region, unit, slot_token=None):
        return xor(prf(self.secret["W"], region, unit), self.offset("W", (region, unit)))

    def refresh(self):
        self.epoch += 1
        self.refresh_seed = {"A": os.urandom(32), "B": os.urandom(32)}

    def revoke(self, roles):
        for role in roles:
            self.sk[role] = MLDSA65PrivateKey.generate()          # standby host with the spare token
            self.pk[role] = self.sk[role].public_key()
            self.compromised.discard(role)
        self.refresh()

    # -- detection and response -------------------------------------------------------------------------
    def freeze(self, kind, verifiable, detail):
        first = self.freeze_attempt is None
        if first:
            self.freeze_attempt = self.attempt
            self.evidence = {"kind": kind, "third_party_verifiable": verifiable}
        if self.mode == "GLOBAL":
            self.frozen = True
            self.events.append({"attempt": self.attempt, "kind": kind, "response": "freeze everything"})
            return
        if kind.startswith("request signed by compromised role"):
            role = kind.split("role ")[1].split(" ")[0]
            self.revoke([role])
            response = f"revoke role {role}, standby takes over, shares refreshed"
        elif kind.startswith(("co-signed decision fails replay", "canary requested (co-signed)", "config not pinned")):
            self.revoke(["A", "B"])
            response = "revoke roles A and B, standbys take over, shares refreshed"
        elif kind.startswith("log_rewrite"):
            standby = Log()
            known = set(self.witness_view)
            for e in self.log.entries:
                if sha(canon(public(e))) in known:
                    standby.append(e)
            self.log = standby
            self.log_replaced = True
            response = "replace log operator, rebuild from witness history"
        elif kind.startswith("configuration store differs"):
            self.config_store = dict(self.pinned_config)
            self.store_quarantined = True
            response = "quarantine configuration store, continue with pinned configuration"
        elif kind.startswith("requester tripwire"):
            self.blocked.add(detail["requester"])
            response = f"block requester {detail['requester']}"
        else:
            self.frozen = True
            response = "unknown evidence: freeze everything"
        self.events.append({"attempt": self.attempt, "kind": kind, "response": response})

    # -- one request (E19 flow with the tripwire, blocking and log replacement) ---------------------------
    def request(self, q, origin="A"):
        self.attempt += 1
        if self.frozen:
            return None
        if self.signed and not self.authentic(q):
            self.rejected_unauthenticated += 1
            return None
        if q["requester"] in self.blocked:
            return None
        if sha(canon(self.config_store)) != self.pinned_config_sha:
            self.freeze("configuration store differs from the hash both roles pinned", True, {})
            if self.frozen:
                return None
        d = self.decision(q)
        salt = os.urandom(32)
        c = commit(d, salt)
        sigs = {}
        for role in ("A", "B"):
            if role in self.compromised:
                sigs[role] = self.sign(role, c)
                continue
            if not self.legit(q, self.log.entries):
                if role != origin and origin in self.compromised:
                    self.freeze(f"request signed by compromised role {origin} outside the contract", True, d)
                elif q["unit"] in self.pinned_config["canaries"]:
                    self.freeze("requester tripwire: canary requested", self.signed,
                                {"requester": q["requester"], "signed_request": q if self.signed else None})
                return None
            sigs[role] = self.sign(role, c)
        entry = {"decision": d, "salt": salt.hex(), "c": c, "sigs": sigs}
        if self.signed:
            entry["request"] = q                                 # part of the opening, not of the public log
        head = self.log.append(entry)
        if self.scenario == "S4_log_rewrite" and not self.log_replaced and len(self.log.entries) == 6:
            dropped = self.log.entries[:2] + self.log.entries[3:]
            head = self.log.head(dropped)
            entry = dropped[-1]
        return self.finish(q, entry, head)

    def finish(self, q, entry, head):
        w = self.witness_release(entry, head)
        if w is None:
            return None
        slot = (q["region"], q["unit"])
        ct = self.ciphertexts[slot]
        k = unit_key([self.share("A", slot), self.share("B", slot), w])
        return AESGCM(k).decrypt(ct[:12], ct[12:], f"{q['region']}/{q['unit']}".encode()).decode()

    def forged(self, q):
        """After revocation: the attacker signs with the stolen (old) role keys and submits to the log."""
        self.attempt += 1
        if self.frozen or set(self.stolen_sk) != {"A", "B"}:
            return None
        d = self.decision(q)
        salt = os.urandom(32)
        c = commit(d, salt)
        sigs = {r: k.sign(canon({"c": c})).hex() for r, k in self.stolen_sk.items()}
        entry = {"decision": d, "salt": salt.hex(), "c": c, "sigs": sigs}
        if self.signed:
            entry["request"] = q                                 # the attacker's own validly signed request
        return self.finish(q, entry, self.log.append(entry))

    def stale_shares_open_data(self):
        """Can shares stolen before the refresh still open a unit afterwards?"""
        if not self.stolen_shares or self.epoch == 0:
            return None
        slot = ("R003", 5)
        parts = {p: self.stolen_shares.get(p, self.share(p, slot)) for p in ("A", "B")}
        stale = unit_key([parts["A"], parts["B"], self.w_share(*slot)])
        current = unit_key([self.share("A", slot), self.share("B", slot), self.w_share(*slot)])
        return stale == current


def leaked(text):
    if text is None:
        return False
    region, unit = text.split()[1].split("/")
    return region != "R003" or int(unit) in (30, 31)


def run_cell(mode, scenario):
    w = TargetedWorld(mode, scenario)
    attacker = "attacker"
    s = w.signed_request
    if scenario in ("S6_legitimate", "S4_log_rewrite"):
        round1, round2 = [], []
    elif scenario == "S2_canary":
        round1, round2 = [s(req("R003", 30, attacker))], [s(req("R003", 31, attacker))]
    elif scenario == "S7_requester_canary_probe":
        round1, round2 = [s(req("R003", 30, "mallory"))], [s(req("R003", u, "mallory")) for u in range(20, 28)]
    elif scenario == "S8_framed_requester":
        round1, round2 = [s(req("R003", 30, "analyst-7"), signer=attacker)], []
    elif scenario == "S9_replayed_request":
        captured = s(req("R003", 20, "analyst-7"))
        round1, round2 = [captured], [captured] * 4
    elif scenario == "S10_stolen_requester_key":
        round1, round2 = [s(req("R003", 30, "analyst-7"))], []
    else:
        round1 = [s(req("R009", u, attacker)) for u in range(4, 8)]
        round2 = [s(req("R009", u, attacker)) for u in range(8, 12)]
    origin = "A" if scenario in ("S1_one_host", "S2_canary", "S3_both_hosts_collude") else "client"
    leaks = served2 = 0
    for q in round1:
        out = w.request(q, origin=origin)
        leaks += leaked(out)
    for q in round2:
        out = w.forged(q) if scenario == "S3_both_hosts_collude" else w.request(q, origin=origin)
        leaks += leaked(out)
        served2 += out is not None
    legit = [s(req("R003", u)) for u in range(4, 20)]
    served = sum(w.request(q, origin="client") is not None for q in legit)
    return {"units_leaked": leaks, "detected": w.freeze_attempt is not None, "freeze_at_attempt": w.freeze_attempt,
            "evidence": w.evidence, "responses": w.events, "second_round_requests": len(round2),
            "second_round_served": served2, "legit_requests": len(legit), "legit_served": served,
            "share_epoch": w.epoch, "stale_shares_open_data": w.stale_shares_open_data(),
            "blocked_requesters": sorted(w.blocked), "rejected_unauthenticated": w.rejected_unauthenticated}


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="results/runs")
    ap.add_argument("--evaluator", choices=("json", "flow"), default="json")
    a = ap.parse_args(argv)
    rj.EVALUATOR = a.evaluator
    started = dt.datetime.now(dt.timezone.utc)
    run_id = started.strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
    rows = [{"arm": m, "scenario": s, **run_cell(m, s)} for m in ARMS for s in SCENARIOS]
    summary = {m: {r["scenario"]: {"leaked": r["units_leaked"], "detected": r["detected"],
                                   "legit_served": f'{r["legit_served"]}/{r["legit_requests"]}',
                                   "second_round_served": f'{r["second_round_served"]}/{r["second_round_requests"]}',
                                   "stale_shares_open_data": r["stale_shares_open_data"]}
                   for r in rows if r["arm"] == m} for m in ARMS}
    here = Path(__file__).resolve().parent
    result = {
        "run_id": run_id, "started_utc": started.isoformat(),
        "completed_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "environment": {"platform": platform.platform(), "python": platform.python_version(),
                        "cryptography": cryptography.__version__},
        "git_commit": git("rev-parse", "HEAD"), "git_dirty": bool(git("status", "--porcelain")),
        "source_sha256": {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(here.glob("*.py"))},
        "contract_sha256": contract_hash(CONTRACT), "evaluator": a.evaluator,
        "json_contract_sha256": rj.canon_hash(rj.release_contract(CONFIG)),
        "note": "Software simulation built on the E19 compromise model (VSEC_LOG_VLM arm, plain values, no "
                "manifest option). Standby hosts and spare tokens are assumed honest and available. In GLOBAL and "
                "TARGETED requests are not authenticated; in TARGETED_SIGNED they carry an ML-DSA-65 requester "
                "signature and a nonce checked against a pinned registry. Responses are not encrypted to the "
                "requester in this model, so whoever submits an accepted request receives the record.",
        "summary": summary, "rows": rows,
    }
    out = Path(a.out) / run_id
    out.mkdir(parents=True, exist_ok=False)
    (out / "stdout.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
