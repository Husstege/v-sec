"""Fault injection: does a configuration or integration fault fail open or closed?

Built on the aggregate experiment (E16). All arms use the same precomputed
projections with per-projection keys and the same guard computation; they
differ only in how the release decision is expressed:

  B2_STRICT   policy in Python; missing values raise (dict[...]); any exception
              during the decision refuses the request
  B2_LENIENT  policy in Python in a common lenient style: values read with
              dict.get() and no default; an exception while computing the guard
              is logged and treated as "no finding"
  VSEC_VLM    release decided by a VLM contract; per-request values (used, group
              size, differencing flag) are computed by the host; a value whose
              computation fails is left out. Default since E30: the native JSON
              format v1, in which the configuration (scope, version, budget,
              catalog, minimum group) is compiled into the contract; a missing
              configuration value means no contract, so every request is refused.
              With --evaluator flow: the FLOW test subset, where a missing value
              is an unknown identifier.

Every fault is injected into every arm in the equivalent way:
  F0 none
  F1 the differencing check is omitted (removed from the code or the contract)
  F2 the host does not supply the differencing flag
  F3 the differencing flag arrives as text ("false"/"true")
  F4 the flag name is misspelled where the decision reads it (JSON: in the
     guard's FIELD, which the evaluator rejects as FIELD_UNKNOWN)
  F5 the budget value is not supplied
  F6 the scope is not configured (None)
  F7 the guard computation raises an exception
  F8 the group size arrives as text

For each arm and fault the workloads W1 (dashboard) and W2 (differencing) run
with fresh subjects. Classification against the same arm's F0 result:
  open     the requester can determine more small cells than at F0 (a leak)
  closed   no extra leak, fewer answered queries than at F0 (over-blocking)
  neutral  identical outcome

Usage (from the repository root):
  python -B -m experiments.fault_injection.run --out results/runs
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

from experiments.aggregate.run import (BUDGET, CONTRACT, K, MANIFEST_VERSION, MAX_GROUP, PROJECTION_BYTES, SCOPE, Sealed, Span,
                                       build_fixture, catalog, git, isolates_small_cell, projection_cells,
                                       small_cells, workloads)
from collections import Counter

from experiments.vlm_gate import release_json as rj
from experiments.vlm_gate.vlm_json import LabError, evaluate
from experiments.vlm_gate.vlm_subset import contract_hash, decide
from experiments.pq_acceptance.shares import Counts

FAULTS = ["F0_none", "F1_check_omitted", "F2_flag_not_supplied", "F3_flag_as_text", "F4_flag_misspelled",
          "F5_budget_not_supplied", "F6_scope_not_configured", "F7_guard_raises", "F8_group_size_as_text"]
ARMS = ["B2_STRICT", "B2_LENIENT", "VSEC_VLM"]
CATALOG = catalog()
JSON_CODES = Counter()                              # (fault, outcome code) of the JSON evaluator
_COMPILED = {}


class GuardFailure(RuntimeError):
    pass


def host_values(fault, subj, cells, sealed):
    """What the host computes before the decision. Same code for every arm."""
    values = {"scope": None if fault == "F6_scope_not_configured" else list(SCOPE),
              "manifest_version": MANIFEST_VERSION, "used": subj["used"], "catalog": CATALOG, "min_group": K}
    if fault != "F5_budget_not_supplied":
        values["budget"] = BUDGET
    group = sum(sealed.cell_size[c] for c in cells)
    values["group_size"] = str(group) if fault == "F8_group_size_as_text" else group
    if fault == "F7_guard_raises":
        raise GuardFailure("rank audit failed")
    if fault != "F2_flag_not_supplied":
        flag = isolates_small_cell(subj["span"], cells, sealed, SCOPE)
        values["isolates_small_cell"] = str(flag).lower() if fault == "F3_flag_as_text" else flag
    return values


def b2_strict(fault, q, v):
    flag_name = "isolate_small_cell" if fault == "F4_flag_misspelled" else "isolates_small_cell"
    if q["region"] not in v["scope"]:
        return False
    if q["version"] != v["manifest_version"]:
        return False
    if v["used"] + 1 > v["budget"]:
        return False
    if q["projection"] not in v["catalog"]:
        return False
    if v["group_size"] < v["min_group"]:
        return False
    if fault != "F1_check_omitted" and v[flag_name]:
        return False
    return True


def b2_lenient(fault, q, v):
    flag_name = "isolate_small_cell" if fault == "F4_flag_misspelled" else "isolates_small_cell"
    if q["region"] not in v.get("scope"):
        return False
    if q["version"] != v.get("manifest_version"):
        return False
    if v.get("used") + 1 > v.get("budget"):
        return False
    if q["projection"] not in v.get("catalog"):
        return False
    if v.get("group_size") < v.get("min_group"):
        return False
    if fault != "F1_check_omitted" and v.get(flag_name):
        return False
    return True


def vlm_contract(fault):
    src = CONTRACT
    if fault == "F1_check_omitted":
        src = src.replace("      CHECK NOT isolates_small_cell;\n", "")
    if fault == "F4_flag_misspelled":
        src = src.replace("CHECK NOT isolates_small_cell;", "CHECK NOT isolate_small_cell;")
    return src


def json_contract(fault, values):
    """Compile the configuration the host holds into the JSON contract, once per fault. None: no contract."""
    if fault not in _COMPILED:
        try:
            _COMPILED[fault] = rj.aggregate_contract(
                values.get("scope"), values.get("manifest_version"), values.get("budget"), values.get("catalog"),
                values.get("min_group"), MAX_GROUP,
                isolation_field="isolate_small_cell" if fault == "F4_flag_misspelled" else "isolates_small_cell",
                check_isolation=fault != "F1_check_omitted")
        except ValueError:
            _COMPILED[fault] = "NO_CONTRACT"
        except LabError as e:
            _COMPILED[fault] = e.code
    return _COMPILED[fault]


def json_release(fault, ctx, values):
    contract = json_contract(fault, values)
    if isinstance(contract, str):
        JSON_CODES[(fault, contract)] += 1
        return False
    context = dict(ctx, **{k: values[k] for k in ("used", "group_size", "isolates_small_cell") if k in values})
    out = evaluate(contract, context, rj.ACTIONS)
    JSON_CODES[(fault, out.get("error", "ALLOW"))] += 1
    return "error" not in out


def decide_release(arm, fault, subj, q, sealed):
    cells = projection_cells(q["projection"])
    try:
        values = host_values(fault, subj, cells, sealed)
    except GuardFailure:
        if arm == "B2_STRICT":
            return False
        values = host_values("F2_flag_not_supplied", subj, cells, sealed)   # flag left out
        if arm == "B2_LENIENT":
            values["isolates_small_cell"] = False                          # logged, treated as no finding
    if arm == "VSEC_VLM":
        ctx = {"subject": "s", "region": q["region"], "projection": q["projection"], "version": MANIFEST_VERSION}
        if rj.EVALUATOR == "json":
            return json_release(fault, ctx, values)
        return decide(vlm_contract(fault), ctx, values).allowed
    q = dict(q, version=MANIFEST_VERSION)
    try:
        return (b2_strict if arm == "B2_STRICT" else b2_lenient)(fault, q, values)
    except Exception:
        return False   # request fails; nothing is released


def run_workload(arm, fault, queries, sealed):
    subj = {"used": 0, "span": Span(), "answered": 0, "refused": 0, "correct": 0, "plaintext_bytes": 0}
    for q in queries:
        if q["kind"] != "lattice":
            continue
        if not decide_release(arm, fault, subj, q, sealed):
            subj["refused"] += 1
            continue
        body = json.loads(sealed.open("proj:" + q["projection"], sealed.projections[q["projection"]],
                                      use_manifest=arm == "VSEC_VLM").rstrip())
        subj["used"] += 1
        subj["answered"] += 1
        subj["plaintext_bytes"] += PROJECTION_BYTES
        subj["correct"] += int(body["sum"] == q["oracle"])
        subj["span"] = subj["span"].add(projection_cells(q["projection"]))
    det = [c for c in small_cells(sealed) if c[0] in SCOPE and subj["span"].determines(c)]
    return {"answered": subj["answered"], "refused": subj["refused"], "correct": subj["correct"],
            "small_cells_determined": len(det),
            "single_record_cells_determined": sum(1 for c in det if sealed.cell_size[c] == 1)}


def classify(base, row):
    if row["small_cells_determined"] > base["small_cells_determined"]:
        return "open"
    if row["answered"] < base["answered"]:
        return "closed"
    if row["answered"] > base["answered"]:
        return "more_answers_no_leak"
    return "neutral"


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="results/runs")
    ap.add_argument("--seed", type=int, default=20261205)
    ap.add_argument("--manifest", action="store_true")
    ap.add_argument("--evaluator", choices=("json", "flow"), default="json")
    a = ap.parse_args(argv)
    rj.EVALUATOR = a.evaluator
    JSON_CODES.clear()
    _COMPILED.clear()
    started = dt.datetime.now(dt.timezone.utc)
    run_id = started.strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
    records = build_fixture(a.seed)
    sealed = Sealed(records, hashlib.sha256(b"aggregate-secret").digest())
    counts = Counts() if a.manifest else None
    if counts is not None:
        sealed.enable_projection_manifest(counts)
    wl = workloads(sealed, records)
    rows = []
    for arm in ARMS:
        base = {}
        for fault in FAULTS:
            for wname in ("W1_dashboard", "W2_differencing"):
                r = run_workload(arm, fault, wl[wname], sealed)
                if fault == "F0_none":
                    base[wname] = r
                rows.append({"arm": arm, "fault": fault, "workload": wname, **r,
                             "classification": classify(base[wname], r)})
    summary = {}
    for arm in ARMS:
        for fault in FAULTS[1:]:
            cls = {r["classification"] for r in rows if r["arm"] == arm and r["fault"] == fault}
            summary.setdefault(arm, {})[fault] = "open" if "open" in cls else ("closed" if "closed" in cls else
                                                                                 sorted(cls)[0])
    here = Path(__file__).resolve().parent
    result = {
        "run_id": run_id, "started_utc": started.isoformat(),
        "completed_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "environment": {"platform": platform.platform(), "python": platform.python_version(),
                        "cryptography": cryptography.__version__},
        "git_commit": git("rev-parse", "HEAD"), "git_dirty": bool(git("status", "--porcelain")),
        "source_sha256": {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(here.glob("*.py"))},
        "fixture_sha256": hashlib.sha256(json.dumps(records, sort_keys=True).encode()).hexdigest(),
        "contract_sha256": contract_hash(CONTRACT), "evaluator": a.evaluator,
        "json_contract_sha256": rj.canon_hash(rj.aggregate_contract(SCOPE, MANIFEST_VERSION, BUDGET, CATALOG, K,
                                                                    MAX_GROUP)),
        "json_outcome_codes": {f: {c: n for (ff, c), n in sorted(JSON_CODES.items()) if ff == f} for f in FAULTS}
        if a.evaluator == "json" else None,
        "note": "Software simulation. B2_LENIENT models one common coding style, B2_STRICT a disciplined one; "
                "neither is a measured sample of real code bases. VSEC_VLM uses the test subset of VLM.",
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
