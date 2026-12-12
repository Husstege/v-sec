"""Fixed length of the sealed DataLense manifest (docs/DATALENSE_FIXED_MANIFEST_LENGTH_PROTOCOL.md, fixed beforehand).

  python -B -m experiments.datalense_copy.manifest_length --out <dir outside the checkout>

Reuses the E39 measurement code unchanged (experiments/datalense_copy/sealed_manifest.py) with two arms: SEALED (the
E39 writer) and PADDED (the writer with a fixed manifest length), both with the unchanged snapshot reader. Adds what a
copy shows per pack: the vector of file sizes and the number of files, and whether that vector gives the field away.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import platform
import shutil
import subprocess
import sys
import tempfile
import uuid
from collections import defaultdict
from pathlib import Path

from experiments.datalense_copy import sealed_manifest as sm

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
WRITERS = {"SEALED": ROOT / "vsec-core-fixes/datalense-sealed-manifest/VsecIndexPackWriter.cs",
           "PADDED": ROOT / "vsec-core-fixes/datalense-fixed-manifest-length/VsecIndexPackWriter.cs"}


def size_vectors(store: Path, truth_by_id):
    """Only what a copy shows: per pack the sorted sizes of its files. Packs whose vector occurs for one field only."""
    vectors = {}
    for pack in store.iterdir():
        if pack.is_dir():
            vectors[pack.name] = tuple(sorted(p.stat().st_size for p in pack.rglob("*") if p.is_file()))
    fields_per_vector = defaultdict(set)
    for pid, v in vectors.items():
        fields_per_vector[v].add(truth_by_id[pid]["field"])
    revealing = sum(len(fields_per_vector[v]) == 1 for v in vectors.values())
    return {"distinct_vectors": len(fields_per_vector),
            "vectors": {",".join(map(str, v)): sorted(f) for v, f in fields_per_vector.items()},
            "packs_whose_field_follows_from_sizes": revealing}


def arm(name, work, truth_rows):
    sm.WRITERS[name] = WRITERS[name]
    result = sm.arm_run(name, work, truth_rows)
    route = json.loads((work / f"map-{name}.json").read_text())
    truth_by_id = {route[f"{t['invoice']}/{t['field']}"]: t for t in truth_rows}
    result["sizes"] = size_vectors(work / f"store-{name}", truth_by_id)
    return result


def expectations(s, p):
    same_as_e39 = lambda a: (a["readable_manifests"] == 0 and a["pairs_linked"] == 0 and a["manifests_with_bom"] == 0
                             and a["reader_correct"] == 96 and a["literal_values_found"] == 0
                             and all(a["recovered"][r][f]["recovered"] == 0 for r in a["recovered"] for f in a["recovered"][r]))
    iban_only = [k for k, v in s["manifest_bytes_by_field"].items() if set(v) == {"iban"}]
    return {
        "SEALED two manifest sizes, one of them only for iban": len(s["manifest_bytes_by_field"]) == 2 and len(iban_only) == 1,
        "SEALED the field follows from the sizes for 32 packs": s["sizes"]["packs_whose_field_follows_from_sizes"] == 32,
        "SEALED otherwise as in E39": same_as_e39(s),
        "PADDED one manifest size for all 96 packs": len(p["manifest_bytes_by_field"]) == 1
            and sum(next(iter(p["manifest_bytes_by_field"].values())).values()) == 96,
        "PADDED one size vector": p["sizes"]["distinct_vectors"] == 1,
        "PADDED the field follows from the sizes for 0 packs": p["sizes"]["packs_whose_field_follows_from_sizes"] == 0,
        "PADDED otherwise as SEALED, unchanged reader 96 of 96": same_as_e39(p),
    }


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args(argv)
    started = dt.datetime.now(dt.timezone.utc)
    run_id = started.strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
    state = dict(git_commit=sm.git("rev-parse", "HEAD"), git_dirty=bool(sm.git("status", "--porcelain")))
    truth_rows = sm.cells()
    out = a.out / run_id
    with tempfile.TemporaryDirectory(prefix="dllen-") as temp:
        work = Path(temp)
        arms = {name: arm(name, work, truth_rows) for name in ("SEALED", "PADDED")}
        out.mkdir(parents=True)
        for log in work.glob("build-*.log"):
            shutil.copy(log, out / log.name)
    checks = expectations(arms["SEALED"], arms["PADDED"])
    dotnet = subprocess.run(["dotnet", "--version"], capture_output=True, text=True).stdout.strip()
    result = {
        "run_id": run_id, "started_utc": started.isoformat(), "completed_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "environment": {"platform": platform.platform(), "python": platform.python_version(), "dotnet_sdk": dotnet},
        **state, "protocol": "docs/DATALENSE_FIXED_MANIFEST_LENGTH_PROTOCOL.md",
        "deviations": ["As in E39, the plain_sha256 route tries a candidate only at a CSV length a readable manifest "
                       "shows; no manifest is readable in either arm here, so the route has nothing to try."],
        "source_sha256": {p.relative_to(ROOT).as_posix(): sm.sha(p.read_bytes()) for p in
                          [sm.READER, *WRITERS.values(), HERE / "probe" / "Program.cs", HERE / "sealed_manifest.py",
                           Path(__file__)]},
        "arms": arms, "expectations_from_the_protocol": checks, "expectations_met": sum(checks.values()),
        "expectations_total": len(checks),
    }
    (out / "stdout.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps({"run_id": run_id, "expectations": checks,
                      "arms": {k: {"manifest_bytes_by_field": v["manifest_bytes_by_field"], "sizes": v["sizes"],
                                   "reader_correct": v["reader_correct"]} for k, v in arms.items()}}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
