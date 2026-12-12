"""Benchmark runner.

Every run gets a unique run ID and a directory with:
  manifest.json  environment, versions, git commit, arguments, fixture hash
  raw.jsonl      one line per (system, query): result hash, correctness, counters, latency
  summary.json   aggregates per system, including every failure and mismatch

A run is NOT a registered measurement. It becomes [M] only after it is entered
in EVIDENCE.md with its run ID. Negative and failed runs are kept, never deleted.

Usage (from the repository root):
  python -m harness.vsecbench.run --systems B0,B1,B2 --seed 1 --records 10000
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import platform
import subprocess
import sys
import traceback
import uuid
from pathlib import Path

import cryptography

from . import __version__, fixtures
from .adapters.vsec_core import VsecCoreAdapter
from .baselines.b0_plaintext import B0Plaintext
from .baselines.b1_vault import B1Vault
from .baselines.b2_segmented import B2Segmented
from .meter import Meter, Stopwatch

SYSTEMS = {"B0": B0Plaintext, "B1": B1Vault, "B2": B2Segmented, "B3": VsecCoreAdapter}


def _git(*args) -> str:
    try:
        return subprocess.run(["git", *args], capture_output=True, text=True, check=True).stdout.strip()
    except Exception:
        return "unknown"


def _hash(obj) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True).encode()).hexdigest()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--systems", default="B0,B1,B2")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--records", type=int, default=10_000)
    ap.add_argument("--points", type=int, default=50)
    ap.add_argument("--misses", type=int, default=10)
    ap.add_argument("--segment-size", type=int, default=4096)
    ap.add_argument("--token-latency-ms", type=float, default=0.0,
                    help="simulated, not measured, token latency")
    ap.add_argument("--out", default="results/runs")
    args = ap.parse_args(argv)

    now = dt.datetime.now(dt.timezone.utc)
    run_id = f"{now:%Y%m%dT%H%M%SZ}-{uuid.uuid4().hex[:8]}"
    out = Path(args.out) / run_id
    out.mkdir(parents=True)

    ds = fixtures.generate(args.seed, args.records)
    queries = fixtures.workload(ds, args.seed, args.points, args.misses)
    manifest = {
        "run_id": run_id,
        "started_utc": now.isoformat(),
        "status": "unregistered",
        "harness_version": __version__,
        "git_commit": _git("rev-parse", "HEAD"),
        "git_dirty": bool(_git("status", "--porcelain")),
        "python": sys.version,
        "platform": platform.platform(),
        "cryptography": cryptography.__version__,
        "args": vars(args),
        "fixture_sha256": ds.sha256,
        "fixture_bytes": len(ds.source),
        "workload_sha256": _hash(queries),
        "instrumentation_coverage": "harness-registered plaintext buffers only (see meter.py)",
        "token": "simulated (token_sim.py); no hardware result",
    }
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2))

    reference = B0Plaintext()
    reference.prepare(ds, Meter())
    expected = [_hash(reference.query(q, Meter())) for q in queries]

    summary = {"run_id": run_id, "systems": {}}
    with open(out / "raw.jsonl", "w") as raw:
        for code in args.systems.split(","):
            cls = SYSTEMS[code]
            kwargs = {}
            if code == "B1":
                kwargs = {"token_latency_ms": args.token_latency_ms}
            elif code == "B2":
                kwargs = {"segment_size": args.segment_size, "token_latency_ms": args.token_latency_ms}
            system = cls(**kwargs)
            sys_summary = {"description": system.description, "queries": 0, "mismatches": 0,
                           "errors": 0, "prepare_error": None}
            prep = Meter()
            try:
                with Stopwatch() as sw:
                    system.prepare(ds, prep)
                sys_summary["prepare_ms"] = sw.elapsed_ms
                sys_summary["prepare_counters"] = prep.snapshot()
            except Exception as exc:
                sys_summary["prepare_error"] = f"{type(exc).__name__}: {exc}"
                raw.write(json.dumps({"system": code, "phase": "prepare", "error": sys_summary["prepare_error"],
                                      "traceback": traceback.format_exc()}) + "\n")
                summary["systems"][code] = sys_summary
                continue
            totals = Meter()
            for i, q in enumerate(queries):
                m = Meter()
                rec = {"system": code, "query_index": i, "query": q}
                try:
                    with Stopwatch() as sw:
                        result = system.query(q, m)
                    rec.update(result_sha256=_hash(result), correct=_hash(result) == expected[i],
                               latency_ms=sw.elapsed_ms, counters=m.snapshot())
                    sys_summary["mismatches"] += not rec["correct"]
                except Exception as exc:
                    rec.update(error=f"{type(exc).__name__}: {exc}", traceback=traceback.format_exc())
                    sys_summary["errors"] += 1
                sys_summary["queries"] += 1
                raw.write(json.dumps(rec) + "\n")
                for k in ("protected_bytes_read", "plaintext_bytes_produced", "full_source_decryptions",
                          "keys_materialized", "token_operations", "response_bytes"):
                    setattr(totals, k, getattr(totals, k) + getattr(m, k))
                totals.peak_resident_plaintext_bytes = max(totals.peak_resident_plaintext_bytes,
                                                           m.peak_resident_plaintext_bytes)
            sys_summary["query_totals"] = {k: v for k, v in totals.snapshot().items()
                                           if k not in ("notes", "unique_plaintext_bytes", "cleartext_index_bytes")}
            summary["systems"][code] = sys_summary
    (out / "summary.json").write_text(json.dumps(summary, indent=2))
    print(json.dumps({"run_id": run_id, "dir": str(out)}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
