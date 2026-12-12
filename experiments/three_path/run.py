"""Run paths A, B and the scoped reference against one fixture and one set of expected answers.

Usage from the repository root:
    python -B -m experiments.three_path.run [--ab-only] [--per-query] [--no-zeroize] [--no-speed]
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import platform
from collections import defaultdict

import cryptography

from .fixture import DEFAULT_RECORDS, DEFAULT_SEED, canonical_digest, generate, manifest_digest, oracle, query_manifest
from .instrumentation import BufferTracker
from .count_hiding import run_count_proof
from .index_leakage import run_index_proof
from .membership import run_membership
from .paths import CHUNK_RECORDS, PATH_C_STATUS, PathA, PathB
from .speed import run_speed_proof
from .scoped import KEY_SCOPES, PathBScoped, condition_checks, key_compromise, placement_comparison

COVERAGE = {
    "measured": "harness-owned plaintext buffers, logical storage reads, AES-GCM calls made by the harness, response bytes",
    "not_measured": [
        "plaintext inside OpenSSL and the cryptography package",
        "interpreter-internal copies and freed memory",
        "the evaluator's own marker-scan results",
        "physical I/O, page cache, swap, core dumps, logs and temporary files",
        "fixed chunk layout of path B, which is derived from the record size and not read from storage",
    ],
    "unauthenticated_window": "GCM writes plaintext before tag verification; peak counters include that window",
}


def run_path(path, queries, expected, zeroize: bool) -> tuple[dict, list]:
    rows, mismatches = [], []
    totals: dict[str, dict] = defaultdict(lambda: defaultdict(int))
    for query, answer in zip(queries, expected):
        result = path.query(query, BufferTracker(zeroize=zeroize))
        observed = {
            "status": result.status,
            "response_bytes": len(result.response),
            "response_sha256": hashlib.sha256(result.response).hexdigest(),
        }
        if any(observed[key] != answer[key] for key in observed):
            mismatches.append({"query_id": query.query_id, "expected": answer, "observed": observed})
        counters = result.counters.as_dict()
        rows.append({"query_id": query.query_id, "case": query.case, **observed, "counters": counters})
        bucket = totals[query.case]
        bucket["queries"] += 1
        for name, value in counters.items():
            if name == "elapsed_ns":
                continue
            if name.startswith("peak_"):
                bucket[f"max_{name}"] = max(bucket[f"max_{name}"], value)
            else:
                bucket[f"sum_{name}"] += value
    deterministic = [{k: v for k, v in row.items() if k != "counters"} | {
        "counters": {k: v for k, v in row["counters"].items() if k != "elapsed_ns"}} for row in rows]
    summary = {
        "index_visibility": path.index_visibility,
        "agreement_with_expected": not mismatches,
        "mismatches": mismatches,
        "counter_digest": canonical_digest(deterministic),
        "by_case": {case: dict(values) for case, values in sorted(totals.items())},
    }
    return summary, rows


def run(
    seed: str = DEFAULT_SEED, records: int = DEFAULT_RECORDS,
    zeroize: bool = True, per_query: bool = False, *, ab_only: bool = False, speed: bool = True,
) -> dict:
    fixture = generate(seed, records)
    queries = query_manifest(fixture)
    expected = oracle(fixture, queries)
    paths = [PathA(fixture), PathB(fixture)]
    report = {
        "environment": {
            "python": platform.python_version(),
            "cryptography": cryptography.__version__,
            "openssl": _openssl_version(),
        },
        "fixture": {
            "seed": seed,
            "records": len(fixture.records),
            "record_bytes": len(fixture.records[0]),
            "version": fixture.version,
            "plaintext_sha256": fixture.digest(),
            "query_manifest_sha256": manifest_digest(queries),
            "expected_answers_sha256": canonical_digest(list(expected)),
            "queries": len(queries),
            "path_b_chunk_records": CHUNK_RECORDS,
        },
        "zeroize_on_release": zeroize,
        "coverage": COVERAGE,
        "paths": {},
        "path_C": PATH_C_STATUS,
    }
    for path in paths:
        summary, rows = run_path(path, queries, expected, zeroize)
        if per_query:
            summary["per_query"] = rows
        report["paths"][path.name] = summary
    if not ab_only:
        scoped = []
        for key_scope in KEY_SCOPES:
            embedded = PathBScoped(fixture, key_scope=key_scope)
            scoped += [embedded, embedded.with_placement("external")]
        for path in scoped:
            summary, rows = run_path(path, queries, expected, zeroize)
            if per_query:
                summary["per_query"] = rows
            report["paths"][path.name] = summary
        report["key_compromise_one_key"] = {
            path.name: key_compromise(path) for path in (*paths, *(p for p in scoped if p.placement == "embedded"))
        }
        report["contract_conditions"] = condition_checks(fixture)
        report["contract_placement"] = placement_comparison(fixture)
        report["wasm_module_activation"] = _module_activation(fixture, zeroize)
        report["membership_signal_regression"] = run_membership(fixture, paths[1])
        report["index_proof"] = run_index_proof(fixture)
        report["count_proof"] = run_count_proof(seed)
        if speed:
            report["speed_proof"] = run_speed_proof(seed)
    return report


def _module_activation(fixture, zeroize: bool) -> dict:
    if importlib.util.find_spec("wasmtime") is None:
        return {"status": "skipped: install wasmtime==51.0.0 to run the WebAssembly module checks"}
    from .wasm_activation import run_module_checks

    return run_module_checks(fixture, zeroize)


def _openssl_version() -> str:
    from cryptography.hazmat.backends.openssl.backend import backend

    return backend.openssl_version_text()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--seed", default=DEFAULT_SEED)
    parser.add_argument("--records", type=int, default=DEFAULT_RECORDS)
    parser.add_argument("--ab-only", action="store_true", help="run only the exposure baselines")
    parser.add_argument("--per-query", action="store_true", help="include per-query counters")
    parser.add_argument("--no-speed", action="store_true", help="skip the wall-clock speed proof")
    parser.add_argument("--no-zeroize", action="store_true", help="positive control: keep released buffers intact")
    arguments = parser.parse_args()
    print(json.dumps(
        run(arguments.seed, arguments.records, not arguments.no_zeroize, arguments.per_query, ab_only=arguments.ab_only, speed=not arguments.no_speed),
        indent=2,
    ))


if __name__ == "__main__":
    main()
