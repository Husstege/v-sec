"""Reference paths A and B. Path C stays open until a reviewed VSEC implementation exists.

Both paths use the same fixture, authorization rule and query semantics.
Each immutable protected source has its own freshly generated session key.
"""

from __future__ import annotations

import hashlib
import time

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .fixture import KEY_SIZE, RECORD_SIZE, Fixture, Query, authorize
from .instrumentation import GCM_TAG_SIZE, BufferTracker, QueryCounters, Store, decrypt_into

CHUNK_RECORDS = 32
INDEX_ENTRY_SIZE = KEY_SIZE + 4 + 2


class Result:
    def __init__(self, status: str, response: bytearray | None, counters: QueryCounters) -> None:
        self.status = status
        self.response = bytes(response) if response is not None else b""
        self.counters = counters


class PathA:
    """Full-file control: authorize, decrypt the entire source, then query it."""

    name = "A_full_file"
    index_visibility = "none; one AES-GCM ciphertext and a 4-byte version header"

    def __init__(self, fixture: Fixture) -> None:
        self.store = Store()
        self.key = AESGCM.generate_key(bit_length=256)
        self.version = fixture.version
        nonce = self.nonce(fixture.version)
        sealed = AESGCM(self.key).encrypt(nonce, fixture.plaintext, self.aad(fixture.version))
        self.store.put("A/meta", fixture.version.to_bytes(4, "big"))
        self.store.put("A/source", sealed)

    def nonce(self, version: int) -> bytes:
        return hashlib.sha256(self.key + b"|nonce|" + version.to_bytes(4, "big")).digest()[:12]

    @staticmethod
    def aad(version: int) -> bytes:
        return b"VSEC-3P|A|" + version.to_bytes(4, "big")

    def sealed_units(self) -> list[tuple[str, bytes, bytes, bytes]]:
        """(unit, nonce, aad, sealed) for the key-compromise measurement."""
        return [("A/source", self.nonce(self.version), self.aad(self.version), bytes(self.store._blobs["A/source"]))]

    def compromised_key(self) -> bytes:
        return self.key

    def query(self, query: Query, tracker: BufferTracker | None = None) -> Result:
        tracker = tracker or BufferTracker()
        counters = QueryCounters()
        started = time.perf_counter_ns()
        status, response = self._run(query, tracker, counters)
        tracker.finish(counters, response)
        counters.elapsed_ns = time.perf_counter_ns() - started
        return Result(status, response, counters)

    def _run(self, query, tracker, counters):
        if not authorize(query):
            return "denied", None
        version = int.from_bytes(self.store.read("A/meta", 0, 4, counters, "metadata"), "big")
        if version != query.expected_version:
            return "stale_version", None
        sealed = self.store.read("A/source", 0, self.store.size("A/source"), counters, "source")
        buffer = decrypt_into(
            self.key, self.nonce(version), self.aad(version),
            sealed[:-GCM_TAG_SIZE], sealed[-GCM_TAG_SIZE:], tracker, counters, "A/source",
        )
        if buffer is None:
            return "integrity_error", None
        counters.full_source_decryptions += 1
        view = memoryview(buffer.data)[: buffer.filled]
        response = None
        try:
            for offset in range(0, buffer.filled, RECORD_SIZE):
                if view[offset : offset + KEY_SIZE] == query.key:
                    response = bytearray(view[offset : offset + RECORD_SIZE])
                    break
        finally:
            view.release()
        return ("ok", response) if response is not None else ("not_found", None)


class PathB:
    """Indexed chunked AEAD: a sorted plaintext offset index and one AES-GCM unit per chunk."""

    name = "B_indexed_chunked_aead"
    index_visibility = (
        "plaintext sorted index of (region, id) keys with chunk and slot numbers; "
        "a storage observer sees every key and its chunk"
    )

    def __init__(self, fixture: Fixture, chunk_records: int = CHUNK_RECORDS) -> None:
        self.store = Store()
        self.key = AESGCM.generate_key(bit_length=256)
        self.chunk_records = chunk_records
        self.version = fixture.version
        records = fixture.records
        self.chunk_count = (len(records) + chunk_records - 1) // chunk_records
        aead = AESGCM(self.key)
        sealed_chunks, self.offsets, entries = [], [], []
        position = 0
        for chunk in range(self.chunk_count):
            members = records[chunk * chunk_records : (chunk + 1) * chunk_records]
            sealed = aead.encrypt(self.nonce(chunk), b"".join(members), self.aad(fixture.version, chunk))
            self.offsets.append((position, len(sealed)))
            position += len(sealed)
            sealed_chunks.append(sealed)
            for slot, record in enumerate(members):
                entries.append(record[:KEY_SIZE] + chunk.to_bytes(4, "big") + slot.to_bytes(2, "big"))
        entries.sort()
        self.entry_count = len(entries)
        self.store.put("B/meta", fixture.version.to_bytes(4, "big") + self.entry_count.to_bytes(4, "big"))
        self.store.put("B/index", b"".join(entries))
        self.store.put("B/source", b"".join(sealed_chunks))

    @staticmethod
    def nonce(chunk: int) -> bytes:
        return bytes(4) + chunk.to_bytes(8, "big")

    @staticmethod
    def aad(version: int, chunk: int) -> bytes:
        return b"VSEC-3P|B|" + version.to_bytes(4, "big") + chunk.to_bytes(4, "big")

    def sealed_units(self) -> list[tuple[str, bytes, bytes, bytes]]:
        blob = self.store._blobs["B/source"]
        return [
            (f"B/chunk/{chunk}", self.nonce(chunk), self.aad(self.version, chunk), bytes(blob[offset : offset + length]))
            for chunk, (offset, length) in enumerate(self.offsets)
        ]

    def compromised_key(self) -> bytes:
        return self.key

    def query(self, query: Query, tracker: BufferTracker | None = None, authorization: str = "before_routing") -> Result:
        """authorization='after_routing' is a deliberate anti-pattern used only as a positive control."""
        tracker = tracker or BufferTracker()
        counters = QueryCounters()
        started = time.perf_counter_ns()
        status, response = self._run(query, tracker, counters, authorization)
        tracker.finish(counters, response)
        counters.elapsed_ns = time.perf_counter_ns() - started
        return Result(status, response, counters)

    def _lookup(self, key: bytes, counters: QueryCounters):
        low, high = 0, self.entry_count
        while low < high:
            middle = (low + high) // 2
            entry = self.store.read("B/index", middle * INDEX_ENTRY_SIZE, INDEX_ENTRY_SIZE, counters, "index")
            probe = entry[:KEY_SIZE]
            if probe == key:
                return int.from_bytes(entry[KEY_SIZE : KEY_SIZE + 4], "big"), int.from_bytes(entry[KEY_SIZE + 4 :], "big")
            if probe < key:
                low = middle + 1
            else:
                high = middle
        return None

    def _run(self, query, tracker, counters, authorization):
        if authorization == "before_routing" and not authorize(query):
            return "denied", None
        meta = self.store.read("B/meta", 0, 8, counters, "metadata")
        version = int.from_bytes(meta[:4], "big")
        if version != query.expected_version:
            return "stale_version", None
        location = self._lookup(query.key, counters)
        if location is None:
            return "not_found", None
        if authorization == "after_routing" and not authorize(query):
            return "denied", None
        chunk, slot = location
        offset, length = self.offsets[chunk]
        sealed = self.store.read("B/source", offset, length, counters, "source")
        buffer = decrypt_into(
            self.key, self.nonce(chunk), self.aad(version, chunk),
            sealed[:-GCM_TAG_SIZE], sealed[-GCM_TAG_SIZE:], tracker, counters, f"B/chunk/{chunk}",
        )
        if buffer is None:
            return "integrity_error", None
        counters.full_source_decryptions += int(self.chunk_count == 1)
        start = slot * RECORD_SIZE
        view = memoryview(buffer.data)[: buffer.filled]
        try:
            if view[start : start + KEY_SIZE] != query.key:
                return "integrity_error", None
            response = bytearray(view[start : start + RECORD_SIZE])
        finally:
            view.release()
        return "ok", response


PATH_C_STATUS = "open: awaiting a reviewed VSEC implementation with the same query interface"
