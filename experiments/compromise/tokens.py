"""VLM on PRF tokens (E21): same decisions, less meaning for the witness.

1. Equivalence. The readable contract (names and unit numbers) and the token
   contract (HMAC tokens and pinned token tables) are evaluated on the same
   requests: every requester x region x unit (including out-of-range units) x
   version x used count. Any difference is a mismatch.
2. Witness knowledge. For a workload of decisions, what can the witness infer
   from what it sees (openings, pinned tables, contract) when it works on plain
   values versus tokens? Recovery of requester, region and unit by reading and by
   dictionary guessing without the token key; and the patterns tokens leave:
   whether two entries have the same requester, the same slot, the same region.
3. Region inference. pair_patterns only compares the fields the witness sees,
   and a token view has no region field, so its same-region count is 0 by
   construction. Here the witness uses everything it holds (slot tokens,
   requester tokens, the pinned token tables and the public number of units per
   region) to guess whether two logged entries with different slots are in the
   same region. Measured for the registered single-region scope and for a
   two-region scope with and without requesters that keep to one region. Also
   measured: a witness that still holds the token table of an earlier,
   single-region scope, compiled under the same token key or under another
   one (a scope that grew, with or without rotating the key). The first case
   reproduces a finding of the independent Windows check of 6 December 2026.

Usage (from the repository root):
  python -B -m experiments.compromise.tokens --out results/runs
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import hmac
import itertools
import json
import os
import platform
import random
import sys
import uuid
from pathlib import Path

import cryptography

from experiments.compromise.run import (CONFIG, CONTRACT, REGIONS, TOKEN_CONTRACT, UNITS, git, token,
                                        token_tables, tokenize_request)
from experiments.vlm_gate.vlm_subset import contract_hash, decide

REQUESTERS = ["analyst-1", "analyst-2", "analyst-7"]


def readable(req, used):
    vals = {k: CONFIG[k] for k in ("scope", "manifest_version", "units_per_region", "budget", "canaries")}
    return decide(CONTRACT, dict(req), dict(vals, used=used)).allowed


def tokenized(k_tok, tables, req, used):
    t = tokenize_request(k_tok, req)
    return decide(TOKEN_CONTRACT, t, dict(tables, used=used)).allowed


def equivalence(k_tok):
    tables = token_tables(k_tok, CONFIG)
    total = mismatches = allowed = 0
    examples = []
    for r, g, u, v, used in itertools.product(REQUESTERS, REGIONS, range(-2, UNITS + 2), (3, 4),
                                              (0, CONFIG["budget"] - 1, CONFIG["budget"])):
        req = {"requester": r, "region": g, "unit": u, "version": v}
        a, b = readable(req, used), tokenized(k_tok, tables, req, used)
        total += 1
        allowed += a
        if a != b:
            mismatches += 1
            if len(examples) < 5:
                examples.append({"request": req, "used": used, "readable": a, "tokens": b})
    return {"requests": total, "allowed_by_readable": allowed, "mismatches": mismatches, "examples": examples}


def witness_view(mode, k_tok, req):
    if mode == "plain":
        return {k: req[k] for k in ("requester", "region", "unit", "version")}
    return tokenize_request(k_tok, req)


def recover(mode, view):
    """Dictionary attack by the witness without the token key."""
    if mode == "plain":
        return (view["requester"], view["region"], view["unit"])
    for r, g, u in itertools.product(REQUESTERS, REGIONS, range(UNITS)):
        for guess_key in (b"", b"\x00" * 32, b"vsec"):            # no access to k_tok
            if token(guess_key, "slot", f"{g}/{u}") == view["slot"] and \
                    token(guess_key, "requester", r) == view["requester"]:
                return (r, g, u)
        if hashlib.sha256(f"slot|{g}/{u}".encode()).hexdigest()[:32] == view["slot"]:
            return (r, g, u)
    return None


def pair_rates(mode, reqs, views):
    """Fraction of truly-equal pairs the witness can recognise as equal, per attribute."""
    out = {}
    for name, truth, seen in (
            ("same_requester", lambda a, b: a["requester"] == b["requester"],
             lambda a, b: a["requester"] == b["requester"]),
            ("same_slot", lambda a, b: (a["region"], a["unit"]) == (b["region"], b["unit"]),
             lambda a, b: (a.get("slot") or (a["region"], a["unit"])) == (b.get("slot") or (b["region"], b["unit"]))),
            ("same_region_different_unit", lambda a, b: a["region"] == b["region"] and a["unit"] != b["unit"],
             lambda a, b: ("region" in a and a["region"] == b["region"]))):
        pairs = [(i, j) for i, j in itertools.combinations(range(len(reqs)), 2) if truth(reqs[i], reqs[j])]
        out[name] = {"true_pairs": len(pairs),
                     "recognised": sum(seen(views[i], views[j]) for i, j in pairs)}
    return out


def slot_tables(k_tok, scope, regions, canaries):
    return {"scope_slots": sorted(token(k_tok, "slot", f"{r}/{u}") for r in scope for u in range(UNITS)),
            "canary_slots": sorted(token(k_tok, "slot", f"{r}/{u}") for r in regions for u in canaries)}


def guess_table_size(a, b, tables):
    """One region in scope (the table holds exactly one region's units): every logged pair shares it.
    Otherwise the tokens in the table cannot be split by region; guess the likelier answer."""
    regions_in_scope = len(tables["scope_slots"]) / UNITS
    return regions_in_scope == 1 or (UNITS - 1) / (len(tables["scope_slots"]) - 1) >= 0.5


def guess_requester(a, b, tables):
    """As guess_table_size, but with several regions in scope: the same requester is assumed to stay in one region."""
    return len(tables["scope_slots"]) / UNITS == 1 or a["requester"] == b["requester"]


def guess_earlier_table(a, b, tables):
    """With the token table of an earlier, smaller scope: two slots are in the same region when both are in
    that table or both are not. Without such a table, as guess_table_size."""
    earlier = tables.get("earlier_scope_slots")
    if earlier is None:
        return guess_table_size(a, b, tables)
    return (a["slot"] in earlier) == (b["slot"] in earlier)


def region_inference(k_tok, seed, entries):
    """Same-region guesses by the witness for logged entries with different slots. Raw accuracy, no floor."""
    regions = ["R001", "R002", "R003", "R004"]
    settings = {
        "single_region_scope": (CONFIG["scope"], REGIONS, lambda rng, home: CONFIG["scope"][0]),
        "two_region_scope_mixed": (regions[:2], regions, lambda rng, home: rng.choice(regions[:2])),
        "two_region_scope_requesters_keep_to_a_region":
            (regions[:2], regions, lambda rng, home: home if rng.random() < 0.9 else rng.choice(regions[:2])),
        "two_region_scope_earlier_one_region_table_same_key":
            (regions[:2], regions, lambda rng, home: rng.choice(regions[:2])),
        "two_region_scope_earlier_one_region_table_other_key":
            (regions[:2], regions, lambda rng, home: rng.choice(regions[:2])),
    }
    out = {}
    for name, (scope, space, pick) in settings.items():
        rng = random.Random(f"{seed}|{name}")
        home = {r: scope[i % len(scope)] for i, r in enumerate(REQUESTERS)}
        reqs = []
        for _ in range(entries):
            requester = rng.choice(REQUESTERS)
            reqs.append({"requester": requester, "region": pick(rng, home[requester]), "unit": rng.randrange(8),
                         "version": 4})
        views = [tokenize_request(k_tok, q) for q in reqs]
        tables = slot_tables(k_tok, scope, space, CONFIG["canaries"])
        if "earlier_one_region_table" in name:              # the scope used to be its first region only
            old_key = k_tok if name.endswith("same_key") else hashlib.sha256(b"rotated|" + k_tok).digest()
            tables["earlier_scope_slots"] = set(slot_tables(old_key, scope[:1], space, [])["scope_slots"])
        pairs = [(i, j) for i, j in itertools.combinations(range(len(reqs)), 2) if views[i]["slot"] != views[j]["slot"]]
        truth = [reqs[i]["region"] == reqs[j]["region"] for i, j in pairs]
        cell = {"regions_in_scope": len(scope), "scope_table_size": len(tables["scope_slots"]),
                "pairs_with_different_slots": len(pairs), "same_region_pairs": sum(truth),
                "majority_baseline": round(max(sum(truth), len(truth) - sum(truth)) / len(truth), 4), "witness": {}}
        for label, guess in (("table_size", guess_table_size), ("same_requester", guess_requester),
                             ("earlier_table", guess_earlier_table)):
            said = [bool(guess(views[i], views[j], tables)) for i, j in pairs]
            cell["witness"][label] = {
                "same_region_recognised": sum(s and t for s, t in zip(said, truth)),
                "false_same_region": sum(s and not t for s, t in zip(said, truth)),
                "accuracy": round(sum(s == t for s, t in zip(said, truth)) / len(truth), 4)}
        cell["best_accuracy_minus_baseline"] = round(
            max(w["accuracy"] for w in cell["witness"].values()) - cell["majority_baseline"], 4)
        out[name] = cell
    return out


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="results/runs")
    ap.add_argument("--seed", type=int, default=20261205)
    ap.add_argument("--entries", type=int, default=24)
    a = ap.parse_args(argv)
    started = dt.datetime.now(dt.timezone.utc)
    run_id = started.strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
    k_tok = os.urandom(32)
    rng = random.Random(a.seed)
    reqs = [{"requester": rng.choice(REQUESTERS), "region": "R003", "unit": rng.randrange(8), "version": 4}
            for _ in range(a.entries)]                     # logged decisions are in scope; small unit range for repeats
    witness = {}
    for mode in ("plain", "tokens"):
        views = [witness_view(mode, k_tok, q) for q in reqs]
        rec = [recover(mode, v) for v in views]
        witness[mode] = {
            "recovered_exact": sum(r == (q["requester"], q["region"], q["unit"]) for r, q in zip(rec, reqs)),
            "entries": len(reqs), "fields_seen": sorted(views[0]), "pair_patterns": pair_rates(mode, reqs, views)}
    tables = token_tables(k_tok, CONFIG)
    witness["tokens"]["table_sizes_seen"] = {"scope_slots": len(tables["scope_slots"]),
                                            "canary_slots": len(tables["canary_slots"])}
    here = Path(__file__).resolve().parent
    result = {
        "run_id": run_id, "started_utc": started.isoformat(),
        "completed_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "environment": {"platform": platform.platform(), "python": platform.python_version(),
                        "cryptography": cryptography.__version__},
        "git_commit": git("rev-parse", "HEAD"), "git_dirty": bool(git("status", "--porcelain")),
        "source_sha256": {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(here.glob("*.py"))},
        "contract_sha256": contract_hash(CONTRACT), "token_contract_sha256": contract_hash(TOKEN_CONTRACT),
        "seed": a.seed,
        "note": "Tokens are deterministic HMAC values under a key held only by the role hosts, so equality and "
                "membership still work and repeated values remain linkable. The token key and the compilation "
                "of the readable configuration into token tables are trusted to the role hosts; a third party "
                "can replay the token contract but cannot check the compilation without the key.",
        "equivalence": equivalence(k_tok), "witness": witness,
        "region_inference": region_inference(k_tok, a.seed, a.entries),
    }
    out = Path(a.out) / run_id
    out.mkdir(parents=True, exist_ok=False)
    (out / "stdout.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
