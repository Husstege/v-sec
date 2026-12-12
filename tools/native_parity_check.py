"""Compare an independent rerun of E31 (native byte parity) with the registered reports.

  python -B tools/native_parity_check.py <registered report.json> <rerun report.json>

The native fixture is generated afresh on every run (file ids, page offsets,
routing identifiers and miss paths differ by construction), and E12 layout
construction is stochastic. Compared, for every arm and every scale measured in
both reports: the manifest workload and the workload with key audit (all
counters), the key audit, and the hit, rejected and forced-miss metrics. Also
compared: the read mode and the hashes of the native sources and of the adapted
program. Not compared, with the reason, is listed in NOT_COMPARED and repeated
in the output.

Coverage counts: a scale the registered run measured and the rerun did not is a
difference. A scale only the rerun measured is reported and compared with
nothing. Exit code 0 when every arm is equal on every common measured scale, no
registered scale is missing and at least one scale was measured in both.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

SECTIONS = ("manifest_workload", "manifest_with_key_audit", "key_audit", "hit", "rejected", "forced_exact_miss")
TOP_LEVEL = ("single_read", "source_sha256", "adapted_program_sha256")
NOT_COMPARED = {
    "*/routing_identifiers": "depends on the random placement of the fixture",
    "B2Region/key_audit/regional_dek/pages_opened": "follows the stochastic layout (pages per region)",
    "miss": "a keyed-Bloom false positive on a random miss path reads one page; differs per fixture",
    "cases, forced_cases": "per-query records with fixture-dependent offsets",
    "file_bytes, build_ms, layout, build_attempts": "layout construction is stochastic; build time is wall-clock",
}


def flatten(obj, path=""):
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            out.update(flatten(v, f"{path}/{k}" if path else k))
        return out
    return {path: obj}


def stable(arm_name, arm):
    out = {}
    for section in SECTIONS:
        for path, value in flatten(arm.get(section, {}), section).items():
            if "/routing_identifiers" in path:
                continue
            if arm_name == "B2Region" and path == "key_audit/regional_dek/pages_opened":
                continue
            out[path] = value
    return out


def compare(registered, rerun):
    ref = json.loads(Path(registered).read_text(encoding="utf-8"))
    new = json.loads(Path(rerun).read_text(encoding="utf-8"))
    a = {s["records"]: s for s in ref["scales"]}
    b = {s["records"]: s for s in new["scales"]}
    scales, status = {}, {}
    missing, extra, compared = [], [], 0
    for n in sorted(set(a) | set(b)):
        sa, sb = a.get(n, {}).get("status"), b.get(n, {}).get("status")
        status[n] = {"registered": sa, "rerun": sb}
        if sa == "measured" and sb != "measured":
            missing.append(n)
        elif sb == "measured" and sa != "measured":
            extra.append(n)
        elif sa == sb == "measured":
            differences = []
            for arm in sorted(set(a[n]["arms"]) | set(b[n]["arms"])):
                if arm not in a[n]["arms"] or arm not in b[n]["arms"]:
                    differences.append(f"{arm}: only in {'registered' if arm in a[n]['arms'] else 'rerun'}")
                    continue
                x, y = stable(arm, a[n]["arms"][arm]), stable(arm, b[n]["arms"][arm])
                compared += len(set(x) | set(y))
                differences += [f"{arm}/{k}: registered {json.dumps(x.get(k))} rerun {json.dumps(y.get(k))}"
                                for k in sorted(set(x) | set(y)) if x.get(k) != y.get(k) or (k in x) != (k in y)]
            scales[n] = {"equal": not differences, "differences": differences[:50]}
    top = {k: {"registered": ref.get(k), "rerun": new.get(k), "equal": ref.get(k) == new.get(k)} for k in TOP_LEVEL}
    return {"registered": ref.get("run_id"), "rerun": new.get("run_id"),
            "rerun_environment": new.get("environment"), "rerun_runtime": new.get("runtime"),
            "rerun_git_commit": new.get("git_commit"), "rerun_git_dirty": new.get("git_dirty"),
            "top_level": {k: v if k == "single_read" else {"equal": v["equal"]} for k, v in top.items()},
            "values_compared": compared, "scales": scales, "status": status,
            "registered_scales_not_measured_in_rerun": missing, "scales_measured_only_in_rerun": extra,
            "not_compared": NOT_COMPARED,
            "equal": bool(scales) and not missing and all(v["equal"] for v in top.values())
                     and all(s["equal"] for s in scales.values())}


if __name__ == "__main__":
    res = compare(sys.argv[1], sys.argv[2])
    print(json.dumps(res, indent=2))
    sys.exit(0 if res["equal"] else 1)
