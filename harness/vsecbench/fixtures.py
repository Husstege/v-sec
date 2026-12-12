"""Deterministic synthetic fixtures. No production data.

Records are canonical JSON, one per line, so that each record maps to an
exact byte range of the source file.
"""

from __future__ import annotations

import hashlib
import json
import random
from dataclasses import dataclass

REGIONS = ["noord", "oost", "zuid", "west", "midden"]
SEGMENTS = ["particulier", "mkb", "groot"]


@dataclass(frozen=True)
class Dataset:
    seed: int
    source: bytes
    ranges: dict  # record id -> (start, end)
    records: dict  # record id -> dict

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.source).hexdigest()


def generate(seed: int, n_records: int) -> Dataset:
    rng = random.Random(seed)
    out, ranges, records, pos = bytearray(), {}, {}, 0
    for i in range(n_records):
        rec = {
            "id": f"c{i:08d}",
            "regio": rng.choice(REGIONS),
            "segment": rng.choice(SEGMENTS),
            "bedrag_cent": rng.randint(100, 10_000_000),
            "jaar": rng.randint(2019, 2026),
        }
        line = json.dumps(rec, sort_keys=True, separators=(",", ":")).encode() + b"\n"
        ranges[rec["id"]] = (pos, pos + len(line))
        records[rec["id"]] = rec
        out += line
        pos += len(line)
    return Dataset(seed, bytes(out), ranges, records)


def workload(dataset: Dataset, seed: int, n_point: int, n_miss: int) -> list:
    """Queries with fixed expected semantics.

    point:  return the record with this id (authorized hit)
    miss:   id does not exist (authorized miss, expected None)
    count:  number of records in a region (aggregate over a projection)
    """
    rng = random.Random(seed ^ 0x5EC)
    ids = sorted(dataset.records)
    queries = [{"kind": "point", "id": rng.choice(ids)} for _ in range(n_point)]
    queries += [{"kind": "miss", "id": f"x{rng.randint(0, 10**8):08d}"} for _ in range(n_miss)]
    queries += [{"kind": "count", "regio": r} for r in REGIONS]
    return queries
