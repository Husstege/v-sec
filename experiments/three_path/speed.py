"""Speed proof: query latency per path as the container grows.

Every path answers the same query manifest against the same expected answers
at each container size. Timings are wall-clock medians per query and depend on
the machine; compare paths only within one run. They are kept out of every
counter digest.

Paths timed:

* A_full_file: decrypts the whole source per query;
* B_indexed_chunked_aead: plaintext sorted index, one chunk per hit;
* B_keyed_tokens: as B, but the index stores HMAC-SHA-256 tokens of the keys,
  so a storage observer sees no key (see the index proof);
* B_scoped_chunk / B_scoped_region: the scoped reference with contract checks,
  derived unit keys, presence and attestation;
* path C through SPEED_UNDER_TEST once a reviewed VSEC path exists.

Run on its own from the repository root:
    python -B -m experiments.three_path.speed [--sizes 1024 4096 16384] [--rounds 5]
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import platform
import statistics
import time

from .fixture import DEFAULT_SEED, KEY_SIZE, generate, oracle, query_manifest
from .index_leakage import TOKEN_SIZE
from .instrumentation import BufferTracker, QueryCounters
from .paths import INDEX_ENTRY_SIZE, PathA, PathB
from .scoped import PathBScoped

SIZES = (1024, 4096, 16384)
ROUNDS = 5

# Path C hook: callable(fixture) -> object with name and query(query, tracker) like PathB, or None.
SPEED_UNDER_TEST = None

assert TOKEN_SIZE == KEY_SIZE, "keyed tokens reuse path B's index entry layout"


class PathBKeyedTokens(PathB):
    """Path B with an index of keyed tokens instead of plaintext keys; the chunks are unchanged."""

    name = "B_keyed_tokens"
    index_visibility = "sorted HMAC-SHA-256 tokens with plaintext chunk and slot numbers; no key visible without the index key"

    def __init__(self, fixture, **kwargs) -> None:
        super().__init__(fixture, **kwargs)
        self.index_key = os.urandom(32)
        plain = self.store._blobs["B/index"]
        entries = []
        for start in range(0, len(plain), INDEX_ENTRY_SIZE):
            entry = plain[start : start + INDEX_ENTRY_SIZE]
            entries.append(self.token(entry[:KEY_SIZE]) + entry[KEY_SIZE:])
        entries.sort()
        self.store.put("B/index", b"".join(entries))

    def token(self, key: bytes) -> bytes:
        return hmac.new(self.index_key, b"VSEC-3P-index|" + key, hashlib.sha256).digest()[:TOKEN_SIZE]

    def _lookup(self, key: bytes, counters: QueryCounters):
        return super()._lookup(self.token(key), counters)


def speed_paths(fixture) -> list:
    paths = [
        PathA(fixture),
        PathB(fixture),
        PathBKeyedTokens(fixture),
        PathBScoped(fixture, key_scope="chunk"),
        PathBScoped(fixture, key_scope="region"),
    ]
    if SPEED_UNDER_TEST is not None:
        paths.append(SPEED_UNDER_TEST(fixture))
    return paths


def _microseconds(values: list[int]) -> dict:
    ordered = sorted(values)
    return {
        "median_us": round(statistics.median(ordered) / 1e3, 1),
        "p95_us": round(ordered[min(len(ordered) - 1, int(0.95 * len(ordered)))] / 1e3, 1),
    }


def time_path(path, queries, expected, rounds: int) -> dict:
    hits, others, mismatches = [], [], 0
    for round_index in range(rounds + 1):  # round 0 warms up and is not timed
        for query, answer in zip(queries, expected):
            started = time.perf_counter_ns()
            result = path.query(query, BufferTracker(zeroize=True))
            elapsed = time.perf_counter_ns() - started
            if round_index == 0:
                mismatches += result.status != answer["status"] or hashlib.sha256(result.response).hexdigest() != answer["response_sha256"]
                continue
            (hits if result.status == "ok" else others).append(elapsed)
    return {"agreement_with_expected": mismatches == 0, "hit": _microseconds(hits), "refused_or_absent": _microseconds(others)}


def run_speed_proof(seed: str = DEFAULT_SEED, sizes=SIZES, rounds: int = ROUNDS) -> dict:
    by_size = {}
    for size in sizes:
        fixture = generate(seed, size)
        queries = query_manifest(fixture)
        expected = oracle(fixture, queries)
        rows = {}
        for path in speed_paths(fixture):
            row = time_path(path, queries, expected, rounds)
            rows[path.name] = row
        a, b = rows["A_full_file"]["hit"]["median_us"], rows["B_indexed_chunked_aead"]["hit"]["median_us"]
        for row in rows.values():
            median = row["hit"]["median_us"]
            row["hit_speedup_vs_A"] = round(a / median, 1) if median else None
            row["hit_cost_vs_B"] = round(median / b, 2) if b else None
        by_size[str(size)] = rows
    first, last = str(sizes[0]), str(sizes[-1])
    growth = {
        name: round(by_size[last][name]["hit"]["median_us"] / by_size[first][name]["hit"]["median_us"], 2)
        for name in by_size[last]
        if by_size[first][name]["hit"]["median_us"]
    }
    return {
        "sizes": list(sizes),
        "timed_rounds": rounds,
        "queries_per_round": len(query_manifest(generate(seed, sizes[0]))),
        "machine": {"python": platform.python_version(), "machine": platform.machine(), "cpus": os.cpu_count()},
        "by_size": by_size,
        f"hit_median_growth_{first}_to_{last}": growth,
        "path_C": "connected" if SPEED_UNDER_TEST is not None else "open: set SPEED_UNDER_TEST to a reviewed VSEC path",
        "note": "Wall-clock medians, machine-dependent and excluded from counter digests; compare paths within one run only.",
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--seed", default=DEFAULT_SEED)
    parser.add_argument("--sizes", type=int, nargs="+", default=list(SIZES))
    parser.add_argument("--rounds", type=int, default=ROUNDS)
    arguments = parser.parse_args()
    print(json.dumps(run_speed_proof(arguments.seed, tuple(arguments.sizes), arguments.rounds), indent=2))


if __name__ == "__main__":
    main()
