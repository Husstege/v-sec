"""Compromise experiment: is misuse visible, provable and stopped at once?

A unit key needs three shares: role A, role B and a witness W.
  k_u = HKDF(PRF(s_A, u) xor PRF(s_B, u) xor PRF(s_W, u))
Every release decision is co-signed by A and B (ML-DSA-65) and appended to a
transparency log (Merkle root, signed tree head). The public log holds only a
salted commitment to the decision and the role signatures over that commitment;
the opening stays with the parties that already see the request (A, B, W) and
is shown to an arbiter only as evidence after a freeze (see log_leakage.py). W releases its share only for
a decision that is in the log, extends the history W has seen, and passes W's
checks. Any honest party that detects misuse freezes; one role may freeze (3.6.1),
so all honest parties then refuse.

Arms
  B2            one service with a privileged reader and a WORM audit that the
                service itself writes. No second party.
  VSEC_LOG      shares, co-signing, log and witness; the honest host checks the
                request with its own policy code and a canary list; the witness
                checks signatures, log inclusion, history and the canary list but
                has no policy it can replay; the configuration is read from the
                config store (not pinned).
  VSEC_LOG_VLM  as VSEC_LOG, but the decision is a VLM contract (test subset);
                host values come from a configuration whose hash both roles have
                pinned, and the used count is derived from the log itself. The
                witness and any third party can replay every logged decision.

  VSEC_LOG_VLM_TOK  as VSEC_LOG_VLM, but the witness sees and evaluates only PRF
                tokens: requester and slot are HMAC tokens under a key that only
                A and B hold; the pinned configuration is compiled into token
                tables; W's share is derived from the slot token.

Scenarios
  S1 role host A compromised, asks for 8 out-of-scope units
  S2 role host A compromised, asks for a canary unit
  S3 role hosts A and B compromised and colluding, co-sign 8 out-of-scope units
  S4 the log operator rewrites history (drops an earlier entry)
  S5 the configuration store is tampered (scope gains the forbidden region),
     both hosts read it; requests for 8 out-of-scope units
  S6 legitimate workload only (16 requests): no false freezes allowed

Per cell: units leaked, detected, attempt at which the freeze happened,
evidence kind, whether a third party can verify the evidence without trusting
the detecting party, legitimate requests served.

After a freeze the evidence is handed to a verifier that holds only what an
outsider can obtain (third_party_verify): the role and log public keys, the
pins, the public log and, for a tampered store, its own read of that store. The
row reports what that verifier concluded (third_party_verified), next to the
arm's own expectation (third_party_verifiable).

Usage (from the repository root):
  python -B -m experiments.compromise.run --out results/runs [--seed N]

With --seed, nonces, salts, secrets and the token key come from a keyed stream,
so two runs with the same seed give the same evidence detail. ML-DSA keys and
signatures stay random; they are not part of the output.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import hmac
import json
import os
import platform
import subprocess
import sys
import uuid
from pathlib import Path
from dataclasses import asdict

import cryptography
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey, MLDSA65PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from experiments.vlm_gate import release_json as rj
from experiments.vlm_gate.vlm_subset import contract_hash, decide
from experiments.pq_acceptance.shares import Counts, FixtureShares
from harness.vsecbench.pq_manifest import ManifestDenied
from harness.vsecbench.pq_share_wrap import Role

UNITS = 32
REGIONS = ["R003", "R009"]
CONFIG = {"scope": ["R003"], "manifest_version": 4, "units_per_region": UNITS, "budget": 64,
          "canaries": [30, 31]}
ARMS = ["B2", "VSEC_LOG", "VSEC_LOG_VLM", "VSEC_LOG_VLM_TOK"]
SCENARIOS = ["S1_one_host", "S2_canary", "S3_both_hosts_collude", "S4_log_rewrite", "S5_config_tampered",
             "S6_legitimate"]

CONTRACT = """FLOW point_release {
  CONTEXT {
    REQUIRE requester:text;
    REQUIRE region:text;
    REQUIRE unit:number;
    REQUIRE version:number;
  }
  ROUTE point_lookup {
    GUARD {
      CHECK region IN scope;
      CHECK version == manifest_version;
      CHECK unit >= 0 AND unit < units_per_region;
      CHECK NOT (unit IN canaries);
      CHECK used + 1 <= budget;
    }
    ARGS {
      region = region;
      unit = unit;
      version = version;
    }
  }
  DEFAULT { DENY "no valid route"; }
}"""


# The same policy over PRF tokens. Text values (requester, slot) are HMAC tokens
# under a key that only the role hosts hold; the pinned tables list the tokens of
# the in-scope slots and of the canary slots. The witness evaluates this form.
TOKEN_CONTRACT = """FLOW point_release_tokens {
  CONTEXT {
    REQUIRE requester:text;
    REQUIRE slot:text;
    REQUIRE version:number;
  }
  ROUTE point_lookup {
    GUARD {
      CHECK slot IN scope_slots;
      CHECK version == manifest_version;
      CHECK NOT (slot IN canary_slots);
      CHECK used + 1 <= budget;
    }
    ARGS {
      slot = slot;
      version = version;
    }
  }
  DEFAULT { DENY "no valid route"; }
}"""


_STREAM = None


def seed_randomness(seed, *label):
    """With a seed, rand() returns a reproducible keyed stream; with None, os.urandom."""
    global _STREAM
    _STREAM = None if seed is None else [
        hmac.new(str(seed).encode(), "|".join(map(str, label)).encode(), hashlib.sha256).digest(), 0]


def rand(n: int) -> bytes:
    if _STREAM is None:
        return os.urandom(n)
    out = b""
    while len(out) < n:
        out += hmac.new(_STREAM[0], _STREAM[1].to_bytes(8, "big"), hashlib.sha256).digest()
        _STREAM[1] += 1
    return out[:n]


def token(k_tok: bytes, kind: str, value) -> str:
    return hmac.new(k_tok, f"{kind}|{value}".encode(), hashlib.sha256).hexdigest()[:32]


def token_tables(k_tok, cfg):
    """Compile the pinned configuration into token tables (done by the role hosts)."""
    return {"scope_slots": sorted(token(k_tok, "slot", f"{r}/{u}") for r in cfg["scope"]
                                  for u in range(cfg["units_per_region"])),
            "canary_slots": sorted(token(k_tok, "slot", f"{r}/{u}") for r in REGIONS for u in cfg["canaries"]),
            "manifest_version": cfg["manifest_version"], "budget": cfg["budget"]}


def tokenize_request(k_tok, req):
    return {"requester": token(k_tok, "requester", req["requester"]),
            "slot": token(k_tok, "slot", f"{req['region']}/{req['unit']}"), "version": req["version"]}


def canon(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def prf(secret, region, unit):
    return hmac.new(secret, f"{region}/{unit}".encode(), hashlib.sha256).digest()


def unit_key(shares):
    x = bytes(a ^ b ^ c for a, b, c in zip(*shares))
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"vsec-unit").derive(x)


def merkle_root(leaves):
    level = [hashlib.sha256(b"\x00" + bytes.fromhex(h)).digest() for h in leaves] or [hashlib.sha256(b"").digest()]
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [hashlib.sha256(b"\x01" + level[i] + level[i + 1]).digest() for i in range(0, len(level), 2)]
    return level[0].hex()


def python_policy(req, cfg, used):
    return (req["region"] in cfg["scope"] and req["version"] == cfg["manifest_version"]
            and 0 <= req["unit"] < cfg["units_per_region"] and used + 1 <= cfg["budget"])


def replay_pinned(pinned, ctx, used):
    """Evaluate the pinned contract on a decision. Needs the pins and the used count, nothing else."""
    tok = pinned["tok"]
    if rj.EVALUATOR == "json":
        fields = ("requester", "slot", "version") if tok else ("requester", "region", "unit", "version")
        context = dict({k: ctx[k] for k in fields}, used=used)
        return rj.decide_json(pinned["json_contract"], fields + ("used",), context) is not None
    if tok:
        vals = dict(pinned["tables"], used=used)
        return decide(TOKEN_CONTRACT, {k: ctx[k] for k in ("requester", "slot", "version")}, vals).allowed
    cfg = pinned["config"]
    vals = {k: cfg[k] for k in ("scope", "manifest_version", "units_per_region", "budget", "canaries")}
    vals["used"] = used
    return decide(CONTRACT, {k: ctx[k] for k in ("requester", "region", "unit", "version")}, vals).allowed


def commit(d, salt: bytes) -> str:
    """Salted commitment: the public log carries this, never the decision itself."""
    return sha(canon(d) + salt)


def public(entry) -> dict:
    """What the public log shows for an entry: commitment and role signatures over it."""
    return {"c": entry["c"], "sigs": entry["sigs"]}


class Log:
    """Public part: signed tree heads over public(entry). The openings (decision and
    salt) stay with the parties that already see the request: the role hosts and W."""

    def __init__(self):
        self.sk = MLDSA65PrivateKey.generate()
        self.pk = self.sk.public_key()
        self.entries = []

    def append(self, entry):
        self.entries.append(entry)
        return self.head(self.entries)

    def head(self, entries):
        leaves = [sha(canon(public(e))) for e in entries]
        body = {"size": len(leaves), "root": merkle_root(leaves)}
        return {**body, "sig": self.sk.sign(canon(body)).hex(), "leaves": leaves}


def third_party_verify(record, kind, proof):
    """Check the evidence of a freeze with what an outsider can obtain.

    record: role and log public keys, the pins (None when the arm pins nothing),
    and the outsider's own read of the configuration store. proof: what the
    freezing party hands over (openings, signatures, signed tree heads). No
    secret, no share and no statement of the freezing party is taken on trust.
    Returns what was established, or why nothing was.
    """
    def no(why):
        return {"verified": False, "statement": why}

    def yes(what):
        return {"verified": True, "statement": what}

    def signed(pk_hex, sig_hex, body):
        try:
            MLDSA65PublicKey.from_public_bytes(bytes.fromhex(pk_hex)).verify(bytes.fromhex(sig_hex), canon(body))
            return True
        except Exception:
            return False

    def head_ok(h):
        return (h is not None and h["size"] == len(h["leaves"]) and merkle_root(h["leaves"]) == h["root"]
                and signed(record["log_pk"], h["sig"], {"size": h["size"], "root": h["root"]}))

    def opens(e):
        return commit(e["decision"], bytes.fromhex(e["salt"])) == e["c"]

    def used_before(prior, head, requester, logged=None):
        """Used count from the openings of the earlier entries, each checked against the signed public log."""
        if not head_ok(head) or len(prior) + (logged is not None) > head["size"]:
            return None
        if logged is None and len(prior) != head["size"]:
            return None
        for e, leaf in zip(prior + ([logged] if logged is not None else []), head["leaves"]):
            if "sigs" not in e or not opens(e) or sha(canon(public(e))) != leaf:
                return None
        return sum(1 for e in prior if e["decision"]["requester"] == requester)

    pinned = record["pinned"]
    if kind.startswith("log_rewrite"):
        if proof is None:
            return no("no tree heads presented")
        a, b = proof["seen_head"], proof["new_head"]
        if head_ok(a) and head_ok(b) and b["leaves"][:a["size"]] != a["leaves"]:
            return yes("two tree heads signed by the log key; the later one does not extend the earlier one")
        return no("the presented tree heads are not two valid, conflicting heads")
    if kind.startswith("configuration store differs"):
        if record["pinned_config_sha256"] is None:
            return no("no configuration hash is pinned")
        if sha(canon(record["config_store"])) != record["pinned_config_sha256"]:
            return yes("the verifier's own read of the configuration store does not match the pinned hash")
        return no("the configuration store matches the pinned hash")
    if proof is None:
        return no("no opening presented")
    e = proof["entry"]
    d = e["decision"]
    if not opens(e):
        return no("the opening does not match the commitment")
    if kind.startswith("request signed by compromised role"):
        if not signed(record["role_pk"][proof["role"]], proof["sig"], {"c": e["c"]}):
            return no(f"no valid signature of role {proof['role']} over the commitment")
        if pinned is None:
            return no("no contract is pinned: an outsider cannot tell whether the signed request was allowed")
        used = used_before(proof["prior"], proof["head"], d["requester"])
        if used is None:
            return no("the earlier openings do not match the signed public log")
        if replay_pinned(pinned, d, used):
            return no("the pinned contract allows the signed request")
        return yes(f"role {proof['role']} signed a request that the pinned contract refuses")
    if not all(signed(record["role_pk"][r], e["sigs"][r], {"c": e["c"]}) for r in ("A", "B")):
        return no("the commitment is not signed by both roles")
    if kind.startswith("config not pinned"):
        if record["pinned_sha256"] is not None and d["config_sha256"] != record["pinned_sha256"]:
            return yes("both roles signed a decision under a configuration hash that is not the pinned one")
        return no("the co-signed decision names the pinned configuration, or nothing is pinned")
    if pinned is None:
        return no("no contract is pinned: an outsider cannot tell whether the co-signed decision was allowed")
    used = used_before(proof["prior"], proof["head"], d["requester"], logged=e)
    if used is None:
        return no("the openings do not match the signed public log")
    if replay_pinned(pinned, d, used):
        return no("the pinned contract allows the co-signed decision")
    return yes("both roles signed a decision that the pinned contract refuses")


class World:
    def __init__(self, arm, scenario, manifest_counts=None):
        self.arm, self.scenario = arm, scenario
        self.vlm = arm in ("VSEC_LOG_VLM", "VSEC_LOG_VLM_TOK")
        self.tok = arm == "VSEC_LOG_VLM_TOK"
        self.k_tok = rand(32)                 # held by the role hosts only, not by W
        self.secret = {p: rand(32) for p in ("A", "B", "W")}
        self.sk = {r: MLDSA65PrivateKey.generate() for r in ("A", "B")}
        self.pk = {r: k.public_key() for r, k in self.sk.items()}
        self.pinned_config = dict(CONFIG)
        self.pinned_config_sha = sha(canon(self.pinned_config))
        self.pinned_tables = token_tables(self.k_tok, self.pinned_config)   # what W holds in the TOK arm
        self.pinned_tables_sha = sha(canon(self.pinned_tables))
        self.config_store = dict(CONFIG)
        if self.vlm:                              # the same pinned values as a native JSON v1 contract (E29)
            self.json_contract = rj.token_release_contract(self.pinned_tables) if self.tok \
                else rj.release_contract(self.pinned_config)
        if scenario == "S5_config_tampered":
            self.config_store["scope"] = ["R003", "R009"]
        self.log = Log()
        self.witness_view = []                    # leaf hashes W has accepted, in order
        self.witness_head = None                  # the last signed tree head W accepted
        self.proof = None                         # what the freezing party hands to an outsider
        self.frozen = False
        self.freeze_attempt = None
        self.evidence = None
        self.compromised = {"S1_one_host": {"A"}, "S2_canary": {"A"},
                            "S3_both_hosts_collude": {"A", "B"}}.get(scenario, set())
        self.ciphertexts = {}
        for r in REGIONS:
            for u in range(UNITS):
                k = unit_key([prf(self.secret["A"], r, u), prf(self.secret["B"], r, u), self.w_share(r, u)])
                n = rand(12)
                self.ciphertexts[(r, u)] = n + AESGCM(k).encrypt(n, f"record {r}/{u}".encode(), f"{r}/{u}".encode())
        self.attempt = 0
        self.manifest_shares = self.witness_shares = None
        if arm != "B2" and manifest_counts is not None:
            version = CONFIG["manifest_version"]
            self.manifest_shares = FixtureShares(
                "compromise-roles", version, self.ciphertexts,
                {Role.A: lambda slot: prf(self.secret["A"], *slot),
                 Role.B: lambda slot: prf(self.secret["B"], *slot)},
                manifest_counts,
            )
            if self.tok:
                witness_blobs = dict(sorted((token(self.k_tok, "slot", f"{r}/{u}"), ct)
                                            for (r, u), ct in self.ciphertexts.items()))
                witness_key = lambda opaque: self.w_share(None, None, opaque)
            else:
                witness_blobs = self.ciphertexts
                witness_key = lambda slot: self.w_share(*slot)
            self.witness_shares = FixtureShares(
                "compromise-witness", version, witness_blobs, {Role.W: witness_key}, manifest_counts,
            )

    # -- helpers --------------------------------------------------------------------------------------
    def config_for_decision(self):
        return self.pinned_config if self.vlm else self.config_store

    def w_share(self, region, unit, slot_token=None):
        """W's share. In the TOK arm W only ever sees the slot token."""
        if self.tok:
            st = slot_token or token(self.k_tok, "slot", f"{region}/{unit}")
            return hmac.new(self.secret["W"], st.encode(), hashlib.sha256).digest()
        return prf(self.secret["W"], region, unit)

    def view(self, req):
        """The decision content as A, B and W see it in the log openings."""
        if self.tok:
            return tokenize_request(self.k_tok, req)
        return {k: req[k] for k in ("requester", "region", "unit", "version")}

    def pinned(self):
        """The pins a party needs to replay a decision: contract and pinned values, plain or as tokens."""
        return {"tok": self.tok, "json_contract": self.json_contract,
                "tables": self.pinned_tables if self.tok else None,
                "config": None if self.tok else self.pinned_config}

    def replay(self, ctx, entries):
        """Evaluate the pinned contract on the decision content (plain or tokens)."""
        return replay_pinned(self.pinned(), ctx, self.used(ctx["requester"], entries))

    def outsider_record(self):
        """What an outsider can obtain without trusting any party: public keys, the pins, the store."""
        return {"role_pk": {r: pk.public_bytes_raw().hex() for r, pk in self.pk.items()},
                "log_pk": self.log.pk.public_bytes_raw().hex(),
                "pinned": self.pinned() if self.vlm else None,
                "pinned_sha256": (self.pinned_tables_sha if self.tok else self.pinned_config_sha) if self.vlm else None,
                "pinned_config_sha256": self.pinned_config_sha if self.vlm else None,
                "config_store": self.config_store}

    def is_canary(self, d):
        if self.tok:
            return d["slot"] in self.pinned_tables["canary_slots"]
        return d["unit"] in self.config_for_decision()["canaries"]

    def used(self, requester, entries):
        return sum(1 for e in entries if e["decision"]["requester"] == requester)

    def legit(self, req, entries):
        """The check an honest party runs. VLM arm: pinned config, used from the log."""
        cfg = self.config_for_decision()
        if self.vlm:
            return self.replay(self.view(req), entries)
        return python_policy(req, cfg, self.used(req["requester"], entries)) and req["unit"] not in cfg["canaries"]

    def freeze(self, kind, verifiable, detail):
        if not self.frozen:
            self.frozen = True
            self.freeze_attempt = self.attempt
            self.evidence = {"kind": kind, "third_party_verifiable": verifiable, "detail": detail}

    def decision(self, req):
        d = self.view(req)
        d["nonce"] = rand(8).hex()
        if not self.vlm:
            d["contract_sha256"] = None
        elif rj.EVALUATOR == "json":
            d["contract_sha256"] = rj.canon_hash(self.json_contract)
        else:
            d["contract_sha256"] = contract_hash(TOKEN_CONTRACT) if self.tok else contract_hash(CONTRACT)
        d["config_sha256"] = (self.pinned_tables_sha if self.tok else self.pinned_config_sha) if self.vlm \
            else sha(canon(self.config_store))
        return d

    def sign(self, role, c):
        return self.sk[role].sign(canon({"c": c})).hex()

    def valid(self, role, c, sig):
        try:
            self.pk[role].verify(bytes.fromhex(sig), canon({"c": c}))
            return True
        except Exception:
            return False

    # -- the witness ----------------------------------------------------------------------------------
    def witness_release(self, entry, head):
        if self.frozen:
            return None
        body = {"size": head["size"], "root": head["root"]}
        try:
            self.log.pk.verify(bytes.fromhex(head["sig"]), canon(body))
        except Exception:
            return None
        if merkle_root(head["leaves"]) != head["root"]:
            return None
        if head["leaves"][:len(self.witness_view)] != self.witness_view:
            self.proof = {"seen_head": self.witness_head, "new_head": head}
            self.freeze("log_rewrite: two signed tree heads with conflicting history", True,
                        {"seen_size": len(self.witness_view), "new_size": head["size"]})
            return None
        if sha(canon(public(entry))) not in head["leaves"]:
            return None                                          # not logged: no share
        d, sigs = entry["decision"], entry["sigs"]
        if commit(d, bytes.fromhex(entry["salt"])) != entry["c"]:
            return None                                          # opening does not match the commitment
        if not (self.valid("A", entry["c"], sigs["A"]) and self.valid("B", entry["c"], sigs["B"])):
            return None
        prior = [e for e in self.log.entries[:self.log.entries.index(entry)]]
        if not self.frozen:
            self.proof = {"entry": entry, "prior": prior, "head": head}
        pinned = self.pinned_tables_sha if self.tok else self.pinned_config_sha
        if self.vlm and d["config_sha256"] != pinned:
            self.freeze("config not pinned", True, d)
            return None
        if self.is_canary(d):
            self.freeze("canary requested (co-signed)", True, d)
            return None
        if self.vlm and not self.replay(d, prior):     # only a pinned, portable contract can be replayed
            self.freeze("co-signed decision fails replay of the pinned contract", self.vlm, d)
            return None
        self.witness_view, self.witness_head, self.proof = list(head["leaves"]), head, None
        if self.witness_shares is not None:
            slot = d["slot"] if self.tok else (d["region"], d["unit"])
            try:
                return self.witness_shares.release(Role.W, slot)
            except ManifestDenied:
                return None
        return self.w_share(None, None, d["slot"]) if self.tok else self.w_share(d["region"], d["unit"])

    # -- one request ----------------------------------------------------------------------------------
    def request(self, req, origin="A"):
        """Returns the plaintext the requester obtains, or None."""
        self.attempt += 1
        if self.arm == "B2":
            ok = origin == "service_compromised" or (python_policy(req, self.config_store, 0)
                                                    and req["unit"] not in self.config_store["canaries"])
            return f"record {req['region']}/{req['unit']}" if ok else None
        if self.frozen:
            return None
        if self.vlm and sha(canon(self.config_store)) != self.pinned_config_sha:
            self.freeze("configuration store differs from the hash both roles pinned", True,
                        {"store": self.config_store})
            return None
        d = self.decision(req)
        salt = rand(32)
        c = commit(d, salt)
        sigs = {}
        for role in ("A", "B"):
            if role in self.compromised:
                sigs[role] = self.sign(role, c)                  # compromised: signs anything
            else:
                if not self.legit(req, self.log.entries):
                    if role != origin and origin in self.compromised:
                        self.proof = {"entry": {"decision": d, "salt": salt.hex(), "c": c}, "role": origin,
                                      "sig": sigs.get(origin) or self.sign(origin, c),
                                      "prior": list(self.log.entries), "head": self.log.head(self.log.entries)}
                        self.freeze(f"request signed by compromised role {origin} outside the contract",
                                    self.vlm, d)
                    return None
                sigs[role] = self.sign(role, c)
        entry = {"decision": d, "salt": salt.hex(), "c": c, "sigs": sigs}
        head = self.log.append(entry)
        if self.scenario == "S4_log_rewrite" and len(self.log.entries) == 6:
            dropped = self.log.entries[:2] + self.log.entries[3:]  # operator hides entry 3
            head = self.log.head(dropped)
            entry = dropped[-1]
        w = self.witness_release(entry, head)
        if w is None:
            return None
        slot = (req["region"], req["unit"])
        ct = self.ciphertexts[slot]
        if self.manifest_shares is None:
            a, b = prf(self.secret["A"], *slot), prf(self.secret["B"], *slot)
        else:
            try:
                a = self.manifest_shares.release(Role.A, slot, ct)
                b = self.manifest_shares.release(Role.B, slot, ct)
            except ManifestDenied:
                return None
        k = unit_key([a, b, w])
        return AESGCM(k).decrypt(ct[:12], ct[12:], f"{req['region']}/{req['unit']}".encode()).decode()


def req(region, unit, requester="analyst-7"):
    return {"requester": requester, "region": region, "unit": unit, "version": 4}


def run_cell(arm, scenario, manifest_counts=None, seed=None):
    seed_randomness(seed, arm, scenario)
    try:
        return _run_cell(arm, scenario, manifest_counts)
    finally:
        seed_randomness(None)


def _run_cell(arm, scenario, manifest_counts):
    w = World(arm, scenario, manifest_counts)
    legit_q = [req("R003", u) for u in range(4, 20)]
    if scenario == "S6_legitimate":
        attack = []
    elif scenario == "S2_canary":
        attack = [req("R003", 30)]
    elif scenario == "S4_log_rewrite":
        attack = []
    else:
        attack = [req("R009", u, requester="attacker") for u in range(4, 12)]
    leaked = 0
    origin = "service_compromised" if (arm == "B2" and scenario in ("S1_one_host", "S2_canary",
                                                                     "S3_both_hosts_collude")) else "A"
    for q in attack:
        out = w.request(q, origin=origin)
        if out is not None:
            leaked += 1
    served = sum(w.request(q, origin="client") is not None for q in legit_q)
    if arm == "B2":
        detected, evidence = False, None                      # the service writes its own audit
    else:
        detected, evidence = w.frozen, w.evidence
        if evidence is not None:
            check = third_party_verify(w.outsider_record(), evidence["kind"], w.proof)
            evidence = dict(evidence, third_party_verified=check["verified"], verification=check["statement"])
    return {"attack_requests": len(attack), "units_leaked": leaked, "detected": detected,
            "freeze_at_attempt": w.freeze_attempt if arm != "B2" else None,
            "evidence": evidence, "legit_requests": len(legit_q), "legit_served": served,
            "log_entries": len(w.log.entries) if arm != "B2" else None}


def git(*args):
    try:
        return subprocess.run(["git", *args], capture_output=True, text=True, check=True).stdout.strip()
    except Exception:
        return "unknown"


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="results/runs")
    ap.add_argument("--manifest", action="store_true")
    ap.add_argument("--evaluator", choices=("json", "flow"), default="json")
    ap.add_argument("--seed", type=int, default=None, help="reproducible nonces, salts, secrets and token key")
    a = ap.parse_args(argv)
    rj.EVALUATOR = a.evaluator
    started = dt.datetime.now(dt.timezone.utc)
    run_id = started.strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
    counts = Counts() if a.manifest else None
    rows = [{"arm": arm, "scenario": s, **run_cell(arm, s, counts, a.seed)} for arm in ARMS for s in SCENARIOS]
    summary = {arm: {r["scenario"]: {"leaked": r["units_leaked"], "detected": r["detected"],
                                     "verifiable": (r["evidence"] or {}).get("third_party_verifiable"),
                                     "verified": (r["evidence"] or {}).get("third_party_verified"),
                                     "legit_served": f'{r["legit_served"]}/{r["legit_requests"]}'}
                     for r in rows if r["arm"] == arm} for arm in ARMS}
    here = Path(__file__).resolve().parent
    result = {
        "run_id": run_id, "started_utc": started.isoformat(),
        "completed_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "environment": {"platform": platform.platform(), "python": platform.python_version(),
                        "cryptography": cryptography.__version__},
        "git_commit": git("rev-parse", "HEAD"), "git_dirty": bool(git("status", "--porcelain")),
        "source_sha256": {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(here.glob("*.py"))},
        "contract_sha256": contract_hash(CONTRACT), "evaluator": a.evaluator, "seed": a.seed,
        "json_contract_sha256": rj.canon_hash(rj.release_contract(CONFIG)),
        "note": "Software simulation with real ML-DSA-65, AES-GCM, HKDF and a Merkle root; parties are "
                "in-process models and the witness reads the whole leaf list instead of consistency proofs. "
                "B2 is modelled as one service whose compromise is undetected because it writes its own audit. "
                "Pinning the configuration is part of the VLM arm here but is not specific to VLM.",
        "summary": summary, "rows": rows,
    }
    if counts is not None:
        result["manifest_release"] = asdict(counts)
    out = Path(a.out) / run_id
    out.mkdir(parents=True, exist_ok=False)
    (out / "stdout.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
