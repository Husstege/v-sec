"""One contract format for both evaluators (E29).

The test subset's FLOW grammar is rejected by the native VLM (E22: SYNTAX_ERROR on
every corpus contract), so E22 compared through an adapter with finite templates.
Here the VSEC release contract is written once in the native JSON format v1
(evidence/vlm/native-json-v1.md) and read directly by the repository evaluator
(vlm_json.py) and by the native VLM. No adapter.

  verify       the repository evaluator against the 14 native checks of bdab1bc:
               9 archived context fixtures and 5 contract-level checks whose
               contracts are reconstructed here from their case names
  equivalence  the JSON form of the release contract of E14-E26 (run.py CONTRACT with
               the pinned CONFIG) against the FLOW subset on every request
  generate     write the corpus for the native VLM: JSON contract, context, allowed
               actions, expected outcome
  compare      compare the native VLM's output with the corpus

Caller rule (the JSON format has no host bindings): the host builds the context
from the request fields (requester, region, unit, version) plus `used`, which it
derives from the log. A request with any other set of fields is refused before
evaluation, as the FLOW subset refuses undeclared or shadowing fields.

Usage (from the repository root):
  python -B -m experiments.vlm_gate.native_json run --out results/runs
  python -B -m experiments.vlm_gate.native_json generate --out evidence/vlm/native-json-corpus.jsonl
  python -B -m experiments.vlm_gate.native_json compare evidence/vlm/native-json-corpus.jsonl native-output.jsonl

Native output format: one JSON line per case: {"case_id": ..., "outcome": {...}}
with outcome either {"route", "action", "args", ...} or {"error": CODE}.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import itertools
import json
import platform
import sys
import uuid
from pathlib import Path

from experiments.compromise.run import CONFIG, CONTRACT, git
from experiments.vlm_gate.vlm_json import canon_hash, decide_text, evaluate, load
from experiments.vlm_gate.vlm_subset import decide

HERE = Path(__file__).resolve().parents[2]
EVIDENCE = HERE / "evidence" / "vlm"
REQUEST_FIELDS = ("requester", "region", "unit", "version")
ACTIONS = ("publish_gate",)


# -- the release contract in JSON v1 -------------------------------------------------------------------
def release_contract(cfg=CONFIG) -> dict:
    """run.py CONTRACT with the pinned configuration compiled into literals (no comparison operators in v1)."""
    units = [u for u in range(cfg["units_per_region"]) if u not in cfg["canaries"]]
    return {
        "FLOW": "point_release", "VERSION": 1,
        "CONTEXT": {"requester": "text", "region": "text", "unit": "int", "version": "int", "used": "int"},
        "ROUTE": [{
            "NAME": "point_lookup",
            "GUARD": [{"FIELD": "region", "OP": "in", "VALUE": list(cfg["scope"])},
                      {"FIELD": "version", "OP": "eq", "VALUE": cfg["manifest_version"]},
                      {"FIELD": "unit", "OP": "in", "VALUE": units},
                      {"FIELD": "used", "OP": "in", "VALUE": list(range(cfg["budget"]))}],
            "ACTION": "publish_gate",
            "ARGS": {"region": "region", "unit": "unit", "version": "version"}}],
        "DEFAULT": "DENY"}


def release_text(cfg=CONFIG) -> str:
    return json.dumps(release_contract(cfg), indent=2) + "\n"


def context_for(request, used):
    """Caller rule. None means refused before evaluation."""
    if not isinstance(request, dict) or set(request) != set(REQUEST_FIELDS):
        return None
    return dict(request, used=used)


def json_decision(request, used, text=None):
    ctx = context_for(request, used)
    if ctx is None:
        return {"error": "CALLER_REFUSED"}
    return decide_text(text or release_text(), ctx, ACTIONS)


def flow_decision(request, used):
    trusted = {k: CONFIG[k] for k in ("scope", "manifest_version", "units_per_region", "budget", "canaries")}
    return decide(CONTRACT, dict(request) if isinstance(request, dict) else request, dict(trusted, used=used))


# -- 14 native checks ----------------------------------------------------------------------------------
def fixture_checks():
    src = (EVIDENCE / "native-json-v1.contract.json").read_text(encoding="utf-8")
    base = json.loads(src)
    good = {"region": "R003", "unit": 7, "version": 3, "release_ready": True}
    for line in (EVIDENCE / "native-json-v1.cases.jsonl").read_text(encoding="utf-8").splitlines():
        r = json.loads(line)
        yield r["case_id"], src, r["context"], list(ACTIONS), r.get("outcome") or {"error": r["error"]}, "archived"

    def variant(f):
        c = json.loads(src)
        f(c)
        return json.dumps(c, indent=2)

    second = dict(base["ROUTE"][0], NAME="second_lookup")
    yield ("action_outside_allowlist", src, good, ["hold"], {"error": "ACTION_DENIED"}, "reconstructed")
    yield ("two_routes_match", variant(lambda c: c["ROUTE"].append(second)), good, list(ACTIONS),
           {"error": "ROUTE_CONFLICT"}, "reconstructed")
    yield ("undeclared_argument_field", variant(lambda c: c["ROUTE"][0]["ARGS"].update(purpose="purpose")), good,
           list(ACTIONS), {"error": "FIELD_UNKNOWN"}, "reconstructed")
    yield ("float_literal_in_integer_guard", variant(lambda c: c["ROUTE"][0]["GUARD"][2].update(VALUE=3.0)), good,
           list(ACTIONS), {"error": "GUARD_TYPE_ERROR"}, "reconstructed")
    yield ("duplicate_json_key", src.replace('"FLOW": "vsec_projection_lookup",',
                                             '"FLOW": "vsec_projection_lookup",\n  "FLOW": "other",'),
           good, list(ACTIONS), {"error": "DUPLICATE_KEY"}, "reconstructed")


def strip(outcome):
    return {k: v for k, v in outcome.items() if k not in ("context_hash", "contract_hash")}


def verify():
    rows = []
    for cid, text, ctx, actions, want, origin in fixture_checks():
        got = decide_text(text, ctx, tuple(actions))
        rows.append({"case_id": cid, "origin": origin, "expected": want, "got": strip(got),
                     "agree": strip(got) == want})
    contract_sha = canon_hash(load((EVIDENCE / "native-json-v1.contract.json").read_text(encoding="utf-8")))
    native = json.loads((EVIDENCE / "native-json-v1.verification.json").read_text(encoding="utf-8"))
    return {"checks": len(rows), "agree": sum(r["agree"] for r in rows),
            "contract_sha256": contract_sha, "contract_sha256_native": native["contract_sha256"],
            "contract_hash_equal": contract_sha == native["contract_sha256"], "rows": rows}


# -- equivalence with the FLOW subset ------------------------------------------------------------------
def requests():
    budget = CONFIG["budget"]
    for r, g, u, v, used in itertools.product(("analyst-1", "analyst-7", "mallory"), ("R003", "R004", "R009"),
                                              range(-2, CONFIG["units_per_region"] + 2), (3, 4, 5),
                                              (0, budget - 2, budget - 1, budget, budget + 1)):
        yield f"grid:{r}:{g}:{u}:{v}:{used}", {"requester": r, "region": g, "unit": u, "version": v}, used
    good = {"requester": "analyst-7", "region": "R003", "unit": 7, "version": 4}
    edges = [("unit_7_0", dict(good, unit=7.0)), ("unit_3_5", dict(good, unit=3.5)), ("unit_true", dict(good, unit=True)),
             ("unit_text", dict(good, unit="7")), ("unit_none", dict(good, unit=None)),
             ("unit_negative_zero", dict(good, unit=-0.0)), ("unit_huge", dict(good, unit=2 ** 63)),
             ("unit_list", dict(good, unit=[7])), ("version_4_0", dict(good, version=4.0)),
             ("version_true", dict(good, version=True)), ("region_number", dict(good, region=3)),
             ("region_list", dict(good, region=["R003"])), ("requester_number", dict(good, requester=7)),
             ("canary_30", dict(good, unit=30)), ("canary_31", dict(good, unit=31)),
             ("extra_field", dict(good, purpose="audit")), ("shadow_used", dict(good, used=0)),
             ("shadow_scope", dict(good, scope=["R009"])),
             ("missing_unit", {k: v for k, v in good.items() if k != "unit"}), ("empty", {})]
    for name, req in edges:
        yield f"edge:{name}", req, 0
    for name, used in (("used_float", 0.0), ("used_true", True), ("used_negative", -1), ("used_text", "0")):
        yield f"edge:{name}", good, used


def equivalence():
    total = mismatches = allows = 0
    examples = []
    text = release_text()
    for cid, req, used in requests():
        f = flow_decision(req, used)
        j = json_decision(req, used, text)
        ja = "error" not in j
        same = f.allowed == ja and (not ja or f.args == j["args"])
        total += 1
        allows += ja
        if not same:
            mismatches += 1
            if len(examples) < 10:
                examples.append({"case_id": cid, "request": req, "used": used, "flow": [f.allowed, f.args],
                                 "json": j})
    return {"requests": total, "allowed": allows, "mismatches": mismatches, "examples": examples}


# -- corpus for the native VLM -------------------------------------------------------------------------
def corpus():
    text = release_text()
    sha = canon_hash(json.loads(text))
    for cid, req, used in requests():
        ctx = context_for(req, used)
        if ctx is None:
            continue                                          # refused by the caller; not an evaluator case
        out = strip(decide_text(text, ctx, ACTIONS))
        yield {"case_id": f"release:{cid}", "contract_file": "point-release.contract.json", "contract_sha256": sha,
               "context": ctx, "allowed_actions": list(ACTIONS), "expected": out}
    for cid, ctext, ctx, actions, want, origin in fixture_checks():
        yield {"case_id": f"fixture:{cid}", "contract": ctext, "context": ctx, "allowed_actions": actions,
               "expected": want, "origin": origin}


def write_corpus(path):
    p = Path(path)
    (p.parent / "point-release.contract.json").write_text(release_text(), encoding="utf-8")
    with p.open("w", encoding="utf-8", newline="\n") as fh:
        for row in corpus():
            fh.write(json.dumps(row, sort_keys=True, ensure_ascii=False) + "\n")
    return hashlib.sha256(p.read_bytes()).hexdigest()


def compare(corpus_path, output_path):
    expected = {}
    for line in Path(corpus_path).read_text(encoding="utf-8").splitlines():
        r = json.loads(line)
        expected[r["case_id"]] = r["expected"]
    seen, mismatches, unknown = set(), [], []
    for line in Path(output_path).read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        got = json.loads(line)
        cid = got.get("case_id")
        if cid not in expected:
            unknown.append(cid)
            continue
        seen.add(cid)
        have = strip(got.get("outcome") or {})
        if have != expected[cid]:
            mismatches.append({"case_id": cid, "expected": expected[cid], "native": have})
    missing = sorted(set(expected) - seen)
    return {"cases": len(expected), "answered": len(seen), "missing": missing[:20], "missing_count": len(missing),
            "unknown_case_ids": unknown[:20], "mismatches": mismatches[:50], "mismatch_count": len(mismatches),
            "agreement": not mismatches and not missing and not unknown}


def main(argv=None):
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--out", default="results/runs")
    g = sub.add_parser("generate")
    g.add_argument("--out", required=True)
    c = sub.add_parser("compare")
    c.add_argument("corpus")
    c.add_argument("output")
    a = ap.parse_args(argv)
    if a.cmd == "generate":
        print(write_corpus(a.out))
        return 0
    if a.cmd == "compare":
        res = compare(a.corpus, a.output)
        print(json.dumps(res, indent=2))
        return 0 if res["agreement"] else 1
    started = dt.datetime.now(dt.timezone.utc)
    run_id = started.strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
    files = {p: hashlib.sha256((HERE / p).read_bytes()).hexdigest() for p in (
        "evidence/vlm/native-json-v1.contract.json", "evidence/vlm/native-json-v1.cases.jsonl",
        "evidence/vlm/native-json-v1.verification.json", "evidence/vlm/native-json-v1.schema.json")}
    result = {
        "run_id": run_id, "started_utc": started.isoformat(),
        "environment": {"platform": platform.platform(), "python": platform.python_version()},
        "git_commit": git("rev-parse", "HEAD"), "git_dirty": bool(git("status", "--porcelain")),
        "source_sha256": {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                          for p in sorted(Path(__file__).resolve().parent.glob("*.py"))},
        "native_fixture_sha256": files,
        "release_contract_sha256": canon_hash(release_contract()),
        "note": "The repository evaluator follows the format description; 9 of the 14 native checks are archived "
                "with their inputs, the other 5 contracts are reconstructed from their case names. The native "
                "VLM has not yet run the release corpus; until it does, this run shows that the JSON form of the "
                "release contract decides as the FLOW subset, not that the native VLM does.",
        "verify": verify(), "equivalence": equivalence(),
    }
    result["completed_utc"] = dt.datetime.now(dt.timezone.utc).isoformat()
    out = Path(a.out) / run_id
    out.mkdir(parents=True, exist_ok=False)
    (out / "stdout.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({k: result[k] for k in ("run_id", "release_contract_sha256")} |
                     {"verify": {k: result["verify"][k] for k in ("checks", "agree", "contract_hash_equal")},
                      "equivalence": result["equivalence"]}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
