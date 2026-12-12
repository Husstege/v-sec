"""Count proof: can a storage observer tell how many records a container holds?

The observer sees every stored part of a container: metadata, routing index,
optional Bloom screen and protected source. It knows the scheme layout but no
secret key. Every observable part gives an estimate or an upper bound for the
number of records, and the observer takes the smallest. The game is played
for several record counts; the observer guesses the nearest candidate count.

The protected source is modeled by its layout: one random byte string per
sealed chunk, of the size AES-GCM would produce. This assumes ciphertext is
indistinguishable from random bytes and tests only what sizes and structure
reveal.

Reference variants:

* plaintext_index: path B; the count is in the metadata, the index and the
  size of the last chunk;
* keyed_tokens_unpadded: keyed tokens, otherwise as path B;
* keyed_tokens_naive_padding: padded to a capacity bucket, but dummy entries
  carry a recognizably invalid plaintext location (positive control);
* keyed_tokens_padded: padded to a capacity bucket with masked locations,
  dummy entries indistinguishable from real ones, and source padded with full
  dummy chunks;
* keyed_bloom_real_entries_only: as keyed_tokens_padded plus a keyed Bloom
  screen sized for the capacity but filled with real entries only;
* keyed_bloom_padded: the Bloom screen also receives dummy entries up to the
  capacity.

Every variant must route each real key to path B's location and return None
for absent keys. Path C connects through COUNT_UNDER_TEST.
"""

from __future__ import annotations

import hashlib
import hmac
import math
import os

from .fixture import KEY_SIZE, RECORD_SIZE, generate
from .index_leakage import BLOOM_HASHES, BLOOM_BITS_PER_ENTRY, LOCATION_SIZE, TOKEN_SIZE, b_locations
from .paths import CHUNK_RECORDS

GCM_TAG = 16
BUCKET = 1024
CANDIDATE_COUNTS = (3000, 3500, 3900, 4096)
INVALID_CHUNK = 0xFFFFFFFF

# Path C hook: callable(fixture) -> container object with the interface of CountContainer, or None.
COUNT_UNDER_TEST = None


def capacity_for(count: int) -> int:
    return math.ceil(count / BUCKET) * BUCKET


def _location_bytes(chunk: int, slot: int) -> bytes:
    return chunk.to_bytes(4, "big") + slot.to_bytes(2, "big")


class CountContainer:
    """One stored container. scheme describes the public layout the observer knows."""

    def __init__(self, fixture, name: str, *, keyed: bool, pad: bool, naive: bool = False, bloom: str | None = None):
        self.name = name
        self.index_key = os.urandom(32) if keyed else None
        self.bloom_key = os.urandom(32)
        self.mask_locations = keyed and pad and not naive
        records = len(fixture.records)
        capacity = capacity_for(records) if pad else records
        self.entry_size = (TOKEN_SIZE if keyed else KEY_SIZE) + LOCATION_SIZE
        locations = b_locations(fixture)

        entries = [self._entry(key, *location) for key, location in locations.items()]
        for _ in range(capacity - records):
            dummy_location = _location_bytes(INVALID_CHUNK, 0) if naive else os.urandom(LOCATION_SIZE)
            entries.append(os.urandom(self.entry_size - LOCATION_SIZE) + dummy_location)
        entries.sort()

        stored_records = capacity if pad else records
        chunks = math.ceil(stored_records / CHUNK_RECORDS)
        sizes = [CHUNK_RECORDS * RECORD_SIZE + GCM_TAG] * chunks
        if not pad and records % CHUNK_RECORDS:
            sizes[-1] = (records % CHUNK_RECORDS) * RECORD_SIZE + GCM_TAG
        self.parts = {
            "meta": (3).to_bytes(4, "big") + (capacity if pad else records).to_bytes(4, "big"),
            "index": b"".join(entries),
            "source": b"".join(os.urandom(size) for size in sizes),
        }
        self.bloom_bits = None
        if bloom:
            self.bloom_bits = BLOOM_BITS_PER_ENTRY * capacity
            screen = bytearray((self.bloom_bits + 7) // 8)
            members = list(locations)
            if bloom == "padded":
                members += [os.urandom(KEY_SIZE) for _ in range(capacity - records)]
            for key in members:
                for position in self._positions(key):
                    screen[position // 8] |= 1 << (position % 8)
            self.parts["bloom"] = bytes(screen)
        self.scheme = {
            "entry_size": self.entry_size,
            "plaintext_locations": not self.mask_locations,
            "meta_count_is_records": not pad,
            "bloom_bits": self.bloom_bits,
            "full_chunk_bytes": CHUNK_RECORDS * RECORD_SIZE + GCM_TAG,
        }

    def _token(self, key: bytes) -> bytes:
        if self.index_key is None:
            return key
        return hmac.new(self.index_key, b"VSEC-3P-index|" + key, hashlib.sha256).digest()[:TOKEN_SIZE]

    def _mask(self, token: bytes) -> bytes:
        return hmac.new(self.index_key, b"VSEC-3P-location|" + token, hashlib.sha256).digest()[:LOCATION_SIZE]

    def _entry(self, key: bytes, chunk: int, slot: int) -> bytes:
        token = self._token(key)
        location = _location_bytes(chunk, slot)
        if self.mask_locations:
            location = bytes(a ^ b for a, b in zip(location, self._mask(token)))
        return token + location

    def _positions(self, key: bytes):
        for index in range(BLOOM_HASHES):
            digest = hmac.new(self.bloom_key, b"VSEC-3P-bloom|" + bytes([index]) + key, hashlib.sha256).digest()
            yield int.from_bytes(digest[:8], "big") % self.bloom_bits

    def lookup(self, key: bytes):
        token = self._token(key)
        index, size = self.parts["index"], self.entry_size
        low, high = 0, len(index) // size
        while low < high:
            middle = (low + high) // 2
            current = index[middle * size : middle * size + len(token)]
            if current == token:
                location = index[middle * size + len(token) : (middle + 1) * size]
                if self.mask_locations:
                    location = bytes(a ^ b for a, b in zip(location, self._mask(token)))
                return int.from_bytes(location[:4], "big"), int.from_bytes(location[4:], "big")
            if current < token:
                low = middle + 1
            else:
                high = middle
        return None


def observe_count(parts: dict, scheme: dict) -> dict:
    """Every observable gives an estimate or upper bound; the observer keeps the smallest."""
    estimates = {}
    if scheme["meta_count_is_records"]:
        estimates["metadata"] = int.from_bytes(parts["meta"][4:8], "big")
    entries = len(parts["index"]) // scheme["entry_size"]
    estimates["index_entries"] = entries
    if scheme["plaintext_locations"]:
        size = scheme["entry_size"]
        estimates["valid_plaintext_locations"] = sum(
            1 for i in range(entries) if parts["index"][(i + 1) * size - LOCATION_SIZE : (i + 1) * size - 2] != INVALID_CHUNK.to_bytes(4, "big")
        )
    full = scheme["full_chunk_bytes"]
    chunks = math.ceil(len(parts["source"]) / full)
    estimates["source_layout"] = (len(parts["source"]) - chunks * GCM_TAG) // RECORD_SIZE
    if scheme["bloom_bits"]:
        bits = scheme["bloom_bits"]
        set_bits = sum(bin(byte).count("1") for byte in parts["bloom"])
        estimates["bloom_fill"] = round(-bits / BLOOM_HASHES * math.log(1 - set_bits / bits), 1)
    source = min(estimates, key=estimates.get)
    return {"estimate": estimates[source], "decisive_observable": source, "observables": estimates}


def routing_errors(container, fixture) -> int:
    expected = b_locations(fixture)
    absent = [os.urandom(KEY_SIZE) for _ in range(200)]
    return sum(container.lookup(key) != expected.get(key) for key in [*expected, *absent])


def reference_containers(fixture) -> list[CountContainer]:
    return [
        CountContainer(fixture, "plaintext_index", keyed=False, pad=False),
        CountContainer(fixture, "keyed_tokens_unpadded", keyed=True, pad=False),
        CountContainer(fixture, "keyed_tokens_naive_padding", keyed=True, pad=True, naive=True),
        CountContainer(fixture, "keyed_tokens_padded", keyed=True, pad=True),
        CountContainer(fixture, "keyed_bloom_real_entries_only", keyed=True, pad=True, bloom="real"),
        CountContainer(fixture, "keyed_bloom_padded", keyed=True, pad=True, bloom="padded"),
    ]


def run_count_proof(seed: str | None = None, counts=CANDIDATE_COUNTS) -> dict:
    kwargs = {"seed": seed} if seed else {}
    variants: dict[str, dict] = {}
    for count in counts:
        fixture = generate(count=count, **kwargs)
        containers = reference_containers(fixture)
        if COUNT_UNDER_TEST is not None:
            containers.append(COUNT_UNDER_TEST(fixture))
        for container in containers:
            observed = observe_count(container.parts, container.scheme)
            guess = min(counts, key=lambda candidate: abs(candidate - observed["estimate"]))
            row = variants.setdefault(container.name, {"cases": [], "routing_errors": 0})
            row["routing_errors"] += routing_errors(container, fixture)
            row["cases"].append({
                "records": count,
                "stored_bytes": sum(len(part) for part in container.parts.values()),
                "observer_estimate": observed["estimate"],
                "decisive_observable": observed["decisive_observable"],
                "observables": observed["observables"],
                "guess_correct": guess == count,
            })
    for row in variants.values():
        cases = row["cases"]
        row["exact_counts_recovered"] = sum(1 for case in cases if case["observer_estimate"] == case["records"])
        row["guesses_correct"] = sum(case["guess_correct"] for case in cases)
        row["mean_absolute_error"] = round(sum(abs(c["observer_estimate"] - c["records"]) for c in cases) / len(cases), 1)
        row["distinguishable_groups"] = len({round(c["observer_estimate"] / 64) for c in cases})
    baseline = {c["records"]: c["stored_bytes"] for c in variants["keyed_tokens_unpadded"]["cases"]}
    for row in variants.values():
        row["storage_overhead_vs_unpadded"] = round(
            sum(c["stored_bytes"] for c in row["cases"]) / sum(baseline[c["records"]] for c in row["cases"]) - 1, 4,
        )
    return {
        "candidate_counts": list(counts),
        "bucket_records": BUCKET,
        "chance_level_correct_guesses": 1,
        "variants": variants,
        "path_C": "connected" if COUNT_UNDER_TEST is not None else "open: set COUNT_UNDER_TEST to a reviewed VSEC container",
        "model_note": "Protected source modeled by sealed-chunk sizes with random bytes; ciphertext assumed indistinguishable from random.",
    }
