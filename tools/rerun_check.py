"""Compare an independent rerun with a registered run.

  python -B tools/rerun_check.py results/runs/<registered> results/runs/<rerun> [--strict]

The whole output is compared, not a chosen section. Nothing is left out by key
name: what is not compared is listed below by path, with the reason, and every
skipped value is counted in the report.

  RUN_METADATA   top-level keys that describe the run, not its result
  IGNORED        paths whose value differs by construction (random evidence
                 detail, wall-clock timings, free text, hashes of logs with
                 fresh keys)
  conditional    the contract hash inside the evidence detail is ignored only
                 when the two runs used different evaluators; the binary hash
                 of a compared product only when the platforms differ

Rows are matched by their identifying fields (arm, scenario, fault, workload,
policy, change, case_id), not by position, so a later version that adds arms or
scenarios does not shift the comparison. What only the rerun has is reported as
`only_in_rerun` and does not make the runs unequal (use --strict to make it
so). What only the registered run has is a difference. A registered run with
nothing to compare is reported as not comparable. Exit code 0 when equal.
"""

from __future__ import annotations

import fnmatch
import json
import sys
from pathlib import Path

RUN_METADATA = ("run_id", "started_utc", "completed_utc", "environment", "git_commit", "git_dirty", "source_sha256")

TOKEN_ARMS = ("VSEC_LOG_VLM_TOK",)        # requester and slot are PRF tokens under a random key in these arms

IGNORED = {
    "note": "free text",
    "deviations": "free text, listed in the run itself",
    "rows/*/evidence/detail/nonce": "random nonce",
    "rows/*/evidence/detail/salt": "random salt",
    "rows/*/role_decisions/*/nonce": "random request nonce",
    "rows/*/shown": "approval text built from fresh ids and keys; what it must contain is compared separately",
    "artifacts/*": "hash of a log written with fresh keys, nonces and times",
    "steady_state_cost/*/ms_per_release": "wall-clock timing",
    "steady_state_cost/*/ms_per_release_runs": "wall-clock timing",
    "steady_state_cost/*/ms_per_release_min": "wall-clock timing",
    "steady_state_cost/*/ms_per_release_max": "wall-clock timing",
    **{f"rows/{arm}|*/evidence/detail/{k}": "derived from the random token key"
       for arm in TOKEN_ARMS for k in ("requester", "slot", "config_sha256", "contract_sha256")},
}
EVALUATOR_DEPENDENT = {"rows/*/evidence/detail/contract_sha256": "contract hash, evaluators differ"}

KEY_FIELDS = ("arm", "scenario", "fault", "workload", "policy", "change", "case_id", "records")


def load(path):
    p = Path(path)
    return json.loads((p / "stdout.json" if p.is_dir() else p).read_text(encoding="utf-8"))


def row_key(rows):
    """Identifying fields shared by every row, if they make the rows unique."""
    if not rows or not all(isinstance(r, dict) for r in rows):
        return None
    fields = [k for k in KEY_FIELDS if all(k in r and isinstance(r[k], (str, int)) for r in rows)]
    if fields and len({tuple(r[k] for k in fields) for r in rows}) == len(rows):
        return fields
    return None


def keyed(rows, fields):
    return {"|".join(str(r[k]) for k in fields): r for r in rows}


class Report:
    def __init__(self, ignored):
        self.patterns = ignored
        self.differences, self.only_in_rerun = [], []
        self.ignored, self.compared = {}, 0

    def reason(self, path):
        for pattern, why in self.patterns.items():
            if fnmatch.fnmatchcase(path, pattern):
                return pattern, why
        return None

    def walk(self, a, b, path=""):
        hit = self.reason(path)
        if hit:
            if a != b:
                self.ignored.setdefault(f"{hit[0]} ({hit[1]})", []).append(path)
            return
        if isinstance(a, dict) and isinstance(b, dict):
            for k in sorted(set(a) | set(b)):
                sub = f"{path}/{k}" if path else k
                if k not in b:
                    self.differences.append(f"{sub}: only in registered")
                elif k not in a:
                    self.only_in_rerun.append(sub)
                else:
                    self.walk(a[k], b[k], sub)
        elif isinstance(a, list) and isinstance(b, list):
            fields = row_key(a)
            if fields and row_key(b) == fields:
                self.walk(keyed(a, fields), keyed(b, fields), path)
            else:
                if len(a) != len(b):
                    self.differences.append(f"{path}: registered has {len(a)} items, rerun {len(b)}")
                for i, (x, y) in enumerate(zip(a, b)):
                    self.walk(x, y, f"{path}/{i}")
        else:
            self.compared += 1
            if a != b or type(a) is not type(b):
                self.differences.append(f"{path}: registered {json.dumps(a)[:120]} rerun {json.dumps(b)[:120]}")


def compare(registered, rerun, strict=False):
    ref, new = load(registered), load(rerun)
    body = {k: v for k, v in ref.items() if k not in RUN_METADATA}
    other = {k: v for k, v in new.items() if k not in RUN_METADATA}
    head = {"registered": ref.get("run_id"), "rerun": new.get("run_id"),
            "rerun_environment": new.get("environment"), "rerun_git_commit": new.get("git_commit"),
            "rerun_git_dirty": new.get("git_dirty")}
    ignored = dict(IGNORED)
    evaluators = (ref.get("evaluator", "flow"), new.get("evaluator", "flow"))
    platforms = [str((run.get("environment") or {}).get("platform", "")).split("-")[0] for run in (ref, new)]
    if platforms[0] != platforms[1]:
        ignored["product/binary_sha256"] = "build of the compared product for another platform (version is compared)"
    if evaluators[0] != evaluators[1]:
        ignored.update(EVALUATOR_DEPENDENT)
        ignored["evaluator"] = "evaluators differ"
        ignored["json_outcome_codes"] = "only produced by the JSON evaluator"
    report = Report(ignored)
    report.walk(body, other)
    if not report.compared:
        return {**head, "equal": False, "error": "no comparable value in the registered run"}
    equal = not report.differences and not (strict and report.only_in_rerun)
    return {**head, "evaluators": {"registered": evaluators[0], "rerun": evaluators[1]},
            "values_compared": report.compared,
            "differences": report.differences[:50], "difference_count": len(report.differences),
            "only_in_rerun": report.only_in_rerun[:50], "only_in_rerun_count": len(report.only_in_rerun),
            "ignored": {k: {"count": len(v), "example": v[0]} for k, v in sorted(report.ignored.items())},
            "not_compared_run_metadata": [k for k in RUN_METADATA if k in ref or k in new],
            "strict": strict, "equal": equal}


if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if a != "--strict"]
    res = compare(args[0], args[1], strict="--strict" in sys.argv)
    print(json.dumps(res, indent=2))
    sys.exit(0 if res["equal"] else 1)
