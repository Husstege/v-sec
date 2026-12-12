"""Differential test: the VLM implementation against the minimal evaluator.

Step 1 (here):     python -B -m experiments.vlm_gate.differential generate --out corpus.jsonl
Step 2 (VLM side): run every line through the VLM implementation and write one
                   JSON line per case: {"case_id": ..., "allowed": bool,
                   "route": str|null, "args": {...}}
Step 3 (here):     python -B -m experiments.vlm_gate.differential compare corpus.jsonl vlm-output.jsonl

Type corpus (number means integer, no decimals, no division):
                   python -B -m experiments.vlm_gate.differential generate-types --out types.jsonl

Each corpus line holds: case_id, contract (source), context (from the request),
trusted (from the host) and expected (the minimal evaluator's decision). The
two implementations must agree exactly on allowed, route and args. Any
disagreement is reported; none is resolved automatically.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import sys

from .run import CONTRACT, PERMISSIVE_CONTRACT
from .vlm_subset import decide

TRUSTED = {"scope": ["R003"], "manifest_version": 3, "used": 0, "budget": 16, "now": 1000,
           "nonce_seen": False, "units_per_region": 512, "all_regions": ["R000", "R003", "R005"]}
GOOD = {"subject": "analyst-1", "region": "R003", "unit": 7, "version": 3, "not_after": 1060}
VALUES = ["R003", "R005", "", 3, 2, 0, -1, 511, 512, 1.5, True, False, None, [1], "7"]


def contracts():
    yield "pinned", CONTRACT
    yield "permissive", PERMISSIVE_CONTRACT
    yield "zero_operand", CONTRACT.replace("CHECK used + 1 <= budget;", "CHECK used + 1 <= budget + 0;")
    yield "division_by_zero", CONTRACT.replace("CHECK used + 1 <= budget;", "CHECK used / 0 <= budget;")
    yield "missing_default", CONTRACT.replace('  DEFAULT { DENY "no valid route"; }\n', "")
    yield "unknown_identifier", CONTRACT.replace("CHECK NOT nonce_seen;", "CHECK NOT replayed;")
    yield "empty_guard", CONTRACT.replace("CHECK unit >= 0 AND unit < units_per_region;", "")


def generate(n_random: int, seed: int):
    rng = random.Random(seed)
    cases = []
    for cname, src in contracts():
        fixed = [("good", GOOD, TRUSTED), ("other_region", dict(GOOD, region="R005"), TRUSTED),
                 ("stale_version", dict(GOOD, version=2), TRUSTED), ("budget_spent", GOOD, dict(TRUSTED, used=16)),
                 ("expired", dict(GOOD, not_after=999), TRUSTED), ("replay", GOOD, dict(TRUSTED, nonce_seen=True)),
                 ("unit_out_of_range", dict(GOOD, unit=512), TRUSTED), ("unit_as_text", dict(GOOD, unit="7"), TRUSTED),
                 ("unit_as_boolean", dict(GOOD, unit=True), TRUSTED),
                 ("missing_unit", {k: v for k, v in GOOD.items() if k != "unit"}, TRUSTED),
                 ("shadow_scope", dict(GOOD, scope=["R005"]), TRUSTED)]
        for label, ctx, trusted in fixed:
            cases.append((f"{cname}:{label}", src, ctx, trusted))
        for i in range(n_random):
            if i % 2:
                ctx = {k: rng.choice(VALUES) for k in GOOD if rng.random() > 0.05}
                trusted = dict(TRUSTED, used=rng.choice([0, 15, 16]), nonce_seen=rng.choice([False, True]))
            else:
                ctx = dict(GOOD, unit=rng.randrange(0, 512), region=rng.choice(["R003", "R003", "R000", "R005"]))
                if rng.random() < 0.5:
                    field = rng.choice(sorted(GOOD))
                    ctx[field] = rng.choice(VALUES)
                trusted = dict(TRUSTED, used=rng.choice([0, 7, 15, 16]), nonce_seen=rng.random() < 0.1)
            cases.append((f"{cname}:random:{i:04d}", src, ctx, trusted))
    for case_id, src, ctx, trusted in cases:
        d = decide(src, ctx, trusted)
        yield {"case_id": case_id, "contract_sha256": hashlib.sha256(src.encode()).hexdigest(), "contract": src,
               "context": ctx, "trusted": trusted,
               "expected": {"allowed": d.allowed, "route": d.route, "args": d.args}}


def type_cases():
    """Edge cases for the integer-only number type, decimal literals, division and undeclared fields."""
    ctx_cases = [("unit_int_control", dict(GOOD)), ("unit_7_0", dict(GOOD, unit=7.0)),
                 ("unit_3_5", dict(GOOD, unit=3.5)), ("unit_negative_zero", dict(GOOD, unit=-0.0)),
                 ("unit_true", dict(GOOD, unit=True)), ("unit_text", dict(GOOD, unit="7")),
                 ("unit_huge", dict(GOOD, unit=2 ** 63)), ("unit_last_valid", dict(GOOD, unit=511)),
                 ("version_3_0", dict(GOOD, version=3.0)), ("version_3_5", dict(GOOD, version=3.5)),
                 ("not_after_float", dict(GOOD, not_after=1060.0)), ("region_number", dict(GOOD, region=3)),
                 ("extra_undeclared_field", dict(GOOD, purpose="audit"))]
    for label, ctx in ctx_cases:
        yield f"types:{label}", CONTRACT, ctx, TRUSTED
    for label, trusted in (("trusted_manifest_float", dict(TRUSTED, manifest_version=3.0)),
                           ("trusted_budget_float", dict(TRUSTED, budget=16.0)),
                           ("trusted_used_float", dict(TRUSTED, used=0.0)),
                           ("trusted_units_float", dict(TRUSTED, units_per_region=512.0))):
        yield f"types:{label}", CONTRACT, GOOD, trusted
    for label, src in (("contract_decimal_literal", CONTRACT.replace("CHECK used + 1 <= budget;",
                                                                    "CHECK used + 1.0 <= budget;")),
                       ("contract_valid_division", CONTRACT.replace("CHECK used + 1 <= budget;",
                                                                   "CHECK used / 1 <= budget;"))):
        yield f"types:{label}", src, GOOD, TRUSTED


def rows(cases):
    for case_id, src, ctx, trusted in cases:
        d = decide(src, ctx, trusted)
        yield {"case_id": case_id, "contract_sha256": hashlib.sha256(src.encode()).hexdigest(), "contract": src,
               "context": ctx, "trusted": trusted,
               "expected": {"allowed": d.allowed, "route": d.route, "args": d.args}}


def compare(corpus_path: str, output_path: str) -> dict:
    expected = {}
    with open(corpus_path, encoding="utf-8") as fh:
        for line in fh:
            row = json.loads(line)
            expected[row["case_id"]] = row["expected"]
    seen, mismatches, extra = set(), [], []
    with open(output_path, encoding="utf-8") as fh:
        for line in fh:
            got = json.loads(line)
            cid = got.get("case_id")
            if cid not in expected:
                extra.append(cid)
                continue
            seen.add(cid)
            want = expected[cid]
            have = {"allowed": got.get("allowed"), "route": got.get("route"), "args": got.get("args") or {}}
            if have != want:
                mismatches.append({"case_id": cid, "expected": want, "vlm": have})
    missing = sorted(set(expected) - seen)
    return {"cases": len(expected), "answered": len(seen), "missing": missing, "unknown_case_ids": extra,
            "mismatches": mismatches, "agreement": not mismatches and not missing and not extra}


def main(argv=None):
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("generate")
    g.add_argument("--out", required=True)
    g.add_argument("--random", type=int, default=200)
    g.add_argument("--seed", type=int, default=20261205)
    t = sub.add_parser("generate-types")
    t.add_argument("--out", required=True)
    c = sub.add_parser("compare")
    c.add_argument("corpus")
    c.add_argument("vlm_output")
    a = ap.parse_args(argv)
    if a.cmd == "generate":
        with open(a.out, "w", encoding="utf-8") as fh:
            for row in generate(a.random, a.seed):
                fh.write(json.dumps(row, sort_keys=True) + "\n")
        return 0
    if a.cmd == "generate-types":
        with open(a.out, "w", encoding="utf-8") as fh:
            for row in rows(type_cases()):
                fh.write(json.dumps(row, sort_keys=True) + "\n")
        return 0
    report = compare(a.corpus, a.vlm_output)
    print(json.dumps(report, indent=2))
    return 0 if report["agreement"] else 1


if __name__ == "__main__":
    sys.exit(main())
