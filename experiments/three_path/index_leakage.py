"""Index proof: what a storage observer learns from the routing index alone.

The observer holds only the stored index artifact and the fixed membership
manifest of 200 fictional identifiers (100 members, 100 nonmembers). It knows
the index scheme but not its secret keys (Kerckhoffs). For each identifier it
decides offline whether the identifier is in the container. The report gives
aggregate counts only and never an identifier list.

Every index variant must also route correctly: for every fixture key, every
manifest query and every membership identifier it must return the same
(chunk, slot) as path B's plaintext index, or None for a key that is absent.

Reference variants, all routing into path B's chunk layout:

* plaintext_sorted: path B's sorted (region, id, chunk, slot) index;
* keyed_tokens: HMAC-SHA-256 tokens of (region, id) under a secret index key;
* unkeyed_bloom_keyed_tokens: a public-hash Bloom screen in front of keyed tokens;
* keyed_bloom_keyed_tokens: a Bloom screen with HMAC-derived positions in front of keyed tokens.

Path C plugs in through INDEX_UNDER_TEST: a factory that returns an object with
the same interface as the reference variants. Its observer test must be the
best known attack on the published scheme without secret keys, and an
independent reviewer should confirm that choice; a scheme that supplies a weak
attack against itself proves nothing.
"""

from __future__ import annotations

import hashlib
import hmac
import math
import os

from .fixture import KEY_SIZE, REGION_SIZE, Fixture, canonical_digest, query_manifest
from .membership import TARGET_REGION, membership_manifest
from .paths import CHUNK_RECORDS

LOCATION_SIZE = 6
TOKEN_SIZE = 16
BLOOM_BITS_PER_ENTRY = 10
BLOOM_HASHES = 7

# Path C hook: set to a callable(fixture) -> index object, or leave None while path C stays open.
INDEX_UNDER_TEST = None


def b_locations(fixture: Fixture, chunk_records: int = CHUNK_RECORDS) -> dict[bytes, tuple[int, int]]:
    return {record[:KEY_SIZE]: divmod(index, chunk_records) for index, record in enumerate(fixture.records)}


def _location_bytes(location: tuple[int, int]) -> bytes:
    return location[0].to_bytes(4, "big") + location[1].to_bytes(2, "big")


def _parse_location(blob: bytes) -> tuple[int, int]:
    return int.from_bytes(blob[:4], "big"), int.from_bytes(blob[4:6], "big")


def _sorted_search(artifact: bytes, probe: bytes, entry_size: int):
    low, high = 0, len(artifact) // entry_size
    while low < high:
        middle = (low + high) // 2
        start = middle * entry_size
        current = artifact[start : start + len(probe)]
        if current == probe:
            return _parse_location(artifact[start + len(probe) : start + len(probe) + LOCATION_SIZE])
        if current < probe:
            low = middle + 1
        else:
            high = middle
    return None


class PlaintextSorted:
    name = "plaintext_sorted"
    secret_parts = ()

    def __init__(self, fixture: Fixture) -> None:
        self.entry_size = KEY_SIZE + LOCATION_SIZE
        entries = sorted(key + _location_bytes(location) for key, location in b_locations(fixture).items())
        self._artifact = b"".join(entries)

    def artifact(self) -> bytes:
        return self._artifact

    def lookup(self, key: bytes):
        return _sorted_search(self._artifact, key, self.entry_size)

    def observer_test(self, artifact: bytes, key: bytes):
        return _sorted_search(artifact, key, self.entry_size) is not None

    def observer_estimated_entries(self, artifact: bytes) -> float:
        return len(artifact) / self.entry_size

    def observer_enumerable_keys(self, artifact: bytes) -> int:
        return len(artifact) // self.entry_size


class KeyedTokens:
    name = "keyed_tokens"
    secret_parts = ("index_key",)

    def __init__(self, fixture: Fixture) -> None:
        self.index_key = os.urandom(32)
        self.entry_size = TOKEN_SIZE + LOCATION_SIZE
        entries = sorted(self.token(key) + _location_bytes(loc) for key, loc in b_locations(fixture).items())
        self._artifact = b"".join(entries)

    def token(self, key: bytes, index_key: bytes | None = None) -> bytes:
        return hmac.new(index_key or self.index_key, b"VSEC-3P-index|" + key, hashlib.sha256).digest()[:TOKEN_SIZE]

    def artifact(self) -> bytes:
        return self._artifact

    def lookup(self, key: bytes):
        return _sorted_search(self._artifact, self.token(key), self.entry_size)

    def observer_test(self, artifact: bytes, key: bytes):
        return None  # no test without the index key; the observer can only guess

    def observer_test_with_leaked_key(self, artifact: bytes, key: bytes):
        return _sorted_search(artifact, self.token(key), self.entry_size) is not None

    def observer_estimated_entries(self, artifact: bytes) -> float:
        return len(artifact) / self.entry_size

    def observer_enumerable_keys(self, artifact: bytes) -> int:
        return 0


class BloomScreenedTokens(KeyedTokens):
    """A Bloom screen stored next to keyed exact tokens. keyed=False uses public hash positions."""

    def __init__(self, fixture: Fixture, keyed: bool) -> None:
        super().__init__(fixture)
        self.keyed = keyed
        self.name = "keyed_bloom_keyed_tokens" if keyed else "unkeyed_bloom_keyed_tokens"
        self.secret_parts = ("index_key", "bloom_key") if keyed else ("index_key",)
        self.bloom_key = os.urandom(32) if keyed else None
        self.bits = BLOOM_BITS_PER_ENTRY * len(fixture.records)
        bloom = bytearray((self.bits + 7) // 8)
        for key in b_locations(fixture):
            for position in self.positions(key, self.bloom_key):
                bloom[position // 8] |= 1 << (position % 8)
        self.bloom = bytes(bloom)
        self.exact = self._artifact
        self._artifact = len(self.bloom).to_bytes(4, "big") + self.bloom + self.exact

    def positions(self, key: bytes, bloom_key: bytes | None):
        for index in range(BLOOM_HASHES):
            material = b"VSEC-3P-bloom|" + index.to_bytes(1, "big") + key
            digest = hmac.new(bloom_key, material, hashlib.sha256).digest() if bloom_key else hashlib.sha256(material).digest()
            yield int.from_bytes(digest[:8], "big") % self.bits

    @staticmethod
    def _split(artifact: bytes) -> tuple[bytes, bytes]:
        size = int.from_bytes(artifact[:4], "big")
        return artifact[4 : 4 + size], artifact[4 + size :]

    def _bloom_hit(self, bloom: bytes, key: bytes, bloom_key: bytes | None) -> bool:
        return all(bloom[p // 8] >> (p % 8) & 1 for p in self.positions(key, bloom_key))

    def lookup(self, key: bytes):
        if not self._bloom_hit(self.bloom, key, self.bloom_key):
            return None
        return _sorted_search(self.exact, self.token(key), self.entry_size)

    def observer_test(self, artifact: bytes, key: bytes):
        if self.keyed:
            return None
        bloom, _ = self._split(artifact)
        return self._bloom_hit(bloom, key, None)

    def observer_test_with_leaked_key(self, artifact: bytes, key: bytes):
        _, exact = self._split(artifact)
        return _sorted_search(exact, self.token(key), self.entry_size) is not None

    def observer_estimated_entries(self, artifact: bytes) -> float:
        bloom, exact = self._split(artifact)
        set_bits = sum(bin(byte).count("1") for byte in bloom)
        bloom_estimate = -self.bits / BLOOM_HASHES * math.log(1 - set_bits / self.bits)
        return len(exact) / self.entry_size if exact else bloom_estimate


def reference_indexes(fixture: Fixture) -> list:
    return [
        PlaintextSorted(fixture),
        KeyedTokens(fixture),
        BloomScreenedTokens(fixture, keyed=False),
        BloomScreenedTokens(fixture, keyed=True),
    ]


def _score(decisions: list[tuple[bool | None, str]]) -> dict:
    """Aggregate an observer's decisions; None (no test possible) counts as a 'nonmember' guess."""
    tp = sum(1 for decision, label in decisions if decision and label == "member")
    fp = sum(1 for decision, label in decisions if decision and label == "nonmember")
    members = sum(1 for _, label in decisions if label == "member")
    nonmembers = len(decisions) - members
    tested = sum(1 for decision, _ in decisions if decision is not None)
    return {
        "identifiers": len(decisions),
        "identifiers_testable": tested,
        "members_recovered": tp,
        "nonmembers_flagged": fp,
        "true_positive_rate": tp / members,
        "false_positive_rate": fp / nonmembers,
        "advantage": tp / members - fp / nonmembers,
    }


def routing_correct(index, fixture: Fixture, manifest) -> dict:
    expected = b_locations(fixture)
    probes = list(expected)
    probes += [query.key for query in query_manifest(fixture)]
    probes += [TARGET_REGION.encode("ascii") + identifier.encode("ascii") for identifier, _ in manifest]
    errors = sum(1 for key in probes if index.lookup(key) != expected.get(key))
    return {"probes": len(probes), "routing_errors": errors}


def evaluate(index, fixture: Fixture, manifest) -> dict:
    artifact = index.artifact()
    keys = [(TARGET_REGION.encode("ascii") + identifier.encode("ascii"), label) for identifier, label in manifest]
    result = {
        "secrets": list(index.secret_parts),
        "artifact_bytes": len(artifact),
        "observer_estimated_entries": round(index.observer_estimated_entries(artifact), 1),
        "observer_enumerable_keys": getattr(index, "observer_enumerable_keys", lambda _: 0)(artifact),
        "routing": routing_correct(index, fixture, manifest),
        "offline_membership_without_keys": _score([(index.observer_test(artifact, key), label) for key, label in keys]),
    }
    if hasattr(index, "observer_test_with_leaked_key"):
        result["offline_membership_with_leaked_index_key"] = _score(
            [(index.observer_test_with_leaked_key(artifact, key), label) for key, label in keys]
        )
    return result


def run_index_proof(fixture: Fixture) -> dict:
    manifest = membership_manifest(fixture)
    variants = reference_indexes(fixture)
    if INDEX_UNDER_TEST is not None:
        variants.append(INDEX_UNDER_TEST(fixture))
    return {
        "manifest_sha256": canonical_digest(manifest),
        "observer": "storage observer with the index artifact and scheme knowledge, without secret keys",
        "fixture_records": len(fixture.records),
        "variants": {index.name: evaluate(index, fixture, manifest) for index in variants},
        "path_C": "connected" if INDEX_UNDER_TEST is not None else "open: set INDEX_UNDER_TEST to a reviewed VSEC index",
        "note": "Offline storage observation only; access patterns, timing and online queries are covered elsewhere.",
    }
