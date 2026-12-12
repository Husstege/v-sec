"""Deterministic synthetic fixture, query manifest, authorization rule and plaintext oracle.

Every value is derived from a public seed. The records are fictional and contain
no production data. Each record carries one unique marker so that a scan of the
harness's own buffers can count which records were readable at a given moment.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass

RECORD_SIZE = 128
REGION_SIZE = 4
ID_SIZE = 12
KEY_SIZE = REGION_SIZE + ID_SIZE
MARKER_SIZE = 16
PAYLOAD_SIZE = RECORD_SIZE - KEY_SIZE - MARKER_SIZE
MARKER_PATTERN = re.compile(rb"MK[0-9a-f]{14}")
REGIONS = tuple(f"R{index:03d}" for index in range(8))
DEFAULT_SEED = "vsec-three-path-fixture-v1"
DEFAULT_RECORDS = 4096
FIXTURE_VERSION = 3
PLANS = ("basic", "plus", "data", "roam")


def stream(seed: str, label: str, size: int) -> bytes:
    return hashlib.shake_256(f"{seed}|{label}".encode()).digest(size)


def stream_int(seed: str, label: str, modulus: int) -> int:
    return int.from_bytes(stream(seed, label, 8), "big") % modulus


def fictional_id(seed: str, label: str) -> str:
    return "999" + str(stream_int(seed, label, 10**9)).zfill(9)


@dataclass(frozen=True)
class Fixture:
    seed: str
    version: int
    records: tuple[bytes, ...]

    @property
    def plaintext(self) -> bytes:
        return b"".join(self.records)

    def digest(self) -> str:
        return hashlib.sha256(self.plaintext).hexdigest()


def record_key(region: str, record_id: str) -> bytes:
    return region.encode("ascii") + record_id.encode("ascii")


def generate(seed: str = DEFAULT_SEED, count: int = DEFAULT_RECORDS, version: int = FIXTURE_VERSION) -> Fixture:
    records = []
    keys = set()
    markers = set()
    for index in range(count):
        attempt = 0
        while True:
            region = REGIONS[stream_int(seed, f"region|{index}|{attempt}", len(REGIONS))]
            record_id = fictional_id(seed, f"id|{index}|{attempt}")
            key = record_key(region, record_id)
            if key not in keys:
                break
            attempt += 1
        marker = b"MK" + hashlib.sha256(f"{seed}|marker|{index}".encode()).hexdigest()[:14].encode()
        if marker in markers:
            raise ValueError("marker collision; choose another seed")
        plan = PLANS[stream_int(seed, f"plan|{index}", len(PLANS))]
        usage = stream_int(seed, f"usage|{index}", 100_000)
        cell = stream_int(seed, f"cell|{index}", 10_000)
        payload = f"plan={plan};usage_mb={usage};cell={cell:04d};".encode("ascii")
        payload = payload.ljust(PAYLOAD_SIZE, b".")
        record = key + marker + payload
        if len(record) != RECORD_SIZE:
            raise ValueError("record layout error")
        keys.add(key)
        markers.add(marker)
        records.append(record)
    return Fixture(seed=seed, version=version, records=tuple(records))


@dataclass(frozen=True)
class Scope:
    regions: tuple[str, ...]
    expires_at: int


@dataclass(frozen=True)
class Query:
    query_id: str
    case: str
    region: str
    record_id: str
    scope: Scope
    at: int
    expected_version: int

    @property
    def key(self) -> bytes:
        return record_key(self.region, self.record_id)


def authorize(query: Query) -> bool:
    """Scope rule shared by every path: the requested region must be in scope and the scope unexpired."""
    return query.region in query.scope.regions and query.at < query.scope.expires_at


def _split(record: bytes) -> tuple[str, str]:
    return record[:REGION_SIZE].decode("ascii"), record[REGION_SIZE:KEY_SIZE].decode("ascii")


def unused_id(fixture: Fixture, label: str) -> str:
    used = {record[REGION_SIZE:KEY_SIZE].decode("ascii") for record in fixture.records}
    attempt = 0
    while True:
        candidate = fictional_id(fixture.seed, f"{label}|{attempt}")
        if candidate not in used:
            return candidate
        attempt += 1


def query_manifest(fixture: Fixture) -> tuple[Query, ...]:
    seed, version, records = fixture.seed, fixture.version, fixture.records
    queries: list[Query] = []

    def pick(label: str) -> bytes:
        return records[stream_int(seed, label, len(records))]

    def add(case: str, region: str, record_id: str, scope: Scope, at: int = 100, expected_version: int = version) -> None:
        queries.append(Query(f"q{len(queries):03d}", case, region, record_id, scope, at, expected_version))

    for index in range(32):
        region, record_id = _split(pick(f"hit|{index}"))
        add("authorized_hit", region, record_id, Scope((region,), 1000))
    for index in range(16):
        region = REGIONS[index % len(REGIONS)]
        add("authorized_miss_unknown_id", region, unused_id(fixture, f"miss|{index}"), Scope((region,), 1000))
    for index in range(8):
        region, record_id = _split(pick(f"other|{index}"))
        other = REGIONS[(REGIONS.index(region) + 1) % len(REGIONS)]
        add("authorized_miss_other_region", other, record_id, Scope((other,), 1000))
    for index in range(8):
        region, record_id = _split(pick(f"denied|{index}"))
        allowed = tuple(r for r in REGIONS if r != region)
        add("denied_out_of_scope", region, record_id, Scope(allowed, 1000))
    for index in range(8):
        region, record_id = _split(pick(f"expired|{index}"))
        add("denied_expired_scope", region, record_id, Scope((region,), 50), at=100)
    for index in range(4):
        region, record_id = _split(pick(f"stale|{index}"))
        add("stale_version", region, record_id, Scope((region,), 1000), expected_version=version - 1)
    return tuple(queries)


def oracle(fixture: Fixture, queries: tuple[Query, ...]) -> tuple[dict, ...]:
    """The single set of expected answers that every path is checked against."""
    table = {record[:KEY_SIZE]: record for record in fixture.records}
    expected = []
    for query in queries:
        response = b""
        if not authorize(query):
            status = "denied"
        elif query.expected_version != fixture.version:
            status = "stale_version"
        elif query.key in table:
            status, response = "ok", table[query.key]
        else:
            status = "not_found"
        expected.append({
            "query_id": query.query_id,
            "status": status,
            "response_bytes": len(response),
            "response_sha256": hashlib.sha256(response).hexdigest(),
        })
    return tuple(expected)


def canonical_digest(value) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def manifest_digest(queries: tuple[Query, ...]) -> str:
    return canonical_digest([asdict(query) for query in queries])
