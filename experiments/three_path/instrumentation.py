"""Counted storage reads, tracked plaintext buffers and a marker scan.

Measurement scope: only buffers that the harness allocates through
BufferTracker. Plaintext inside OpenSSL, interpreter-internal copies, the
evaluator's own scan results, swap and core dumps are outside this scope.
"""

from __future__ import annotations

from dataclasses import dataclass, field, fields

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from .fixture import MARKER_PATTERN

GCM_TAG_SIZE = 16
UPDATE_INTO_SLACK = 15


@dataclass
class QueryCounters:
    metadata_bytes_read: int = 0
    index_bytes_read: int = 0
    source_bytes_read: int = 0
    ciphertext_bytes_submitted: int = 0
    authentication_failures: int = 0
    plaintext_bytes_written: int = 0
    authenticated_plaintext_bytes: int = 0
    full_source_decryptions: int = 0
    peak_tracked_plaintext_bytes: int = 0
    peak_readable_markers: int = 0
    returned_bytes: int = 0
    returned_markers: int = 0
    residual_markers: int = 0
    elapsed_ns: int = 0
    decrypted_units: set = field(default_factory=set)

    def as_dict(self) -> dict:
        values = {f.name: getattr(self, f.name) for f in fields(self) if f.name != "decrypted_units"}
        values["unique_units_decrypted"] = len(self.decrypted_units)
        return values


class Store:
    """In-memory protected storage. Counts logical bytes read; physical I/O is not observed."""

    def __init__(self) -> None:
        self._blobs: dict[str, bytearray] = {}

    def put(self, name: str, data: bytes) -> None:
        self._blobs[name] = bytearray(data)

    def size(self, name: str) -> int:
        return len(self._blobs[name])

    def read(self, name: str, offset: int, length: int, counters: QueryCounters, kind: str) -> bytes:
        attribute = f"{kind}_bytes_read"
        setattr(counters, attribute, getattr(counters, attribute) + length)
        return bytes(self._blobs[name][offset : offset + length])

    def flip_byte(self, name: str, offset: int) -> None:
        self._blobs[name][offset] ^= 0x01


class TrackedBuffer:
    def __init__(self, size: int) -> None:
        self.data = bytearray(size)
        self.filled = 0


def distinct_markers(buffers) -> set:
    found = set()
    for buffer in buffers:
        found.update(match.group(0) for match in MARKER_PATTERN.finditer(buffer.data))
    return found


class BufferTracker:
    """Owns the working plaintext buffers of one query and scans them for markers."""

    def __init__(self, zeroize: bool = True) -> None:
        self.zeroize = zeroize
        self.live: list[TrackedBuffer] = []
        self.released: list[TrackedBuffer] = []

    def allocate(self, size: int) -> TrackedBuffer:
        buffer = TrackedBuffer(size)
        self.live.append(buffer)
        return buffer

    def snapshot(self, counters: QueryCounters) -> None:
        tracked = sum(buffer.filled for buffer in self.live)
        counters.peak_tracked_plaintext_bytes = max(counters.peak_tracked_plaintext_bytes, tracked)
        counters.peak_readable_markers = max(counters.peak_readable_markers, len(distinct_markers(self.live)))

    def release(self, buffer: TrackedBuffer) -> None:
        if self.zeroize:
            buffer.data[:] = bytearray(len(buffer.data))
        buffer.filled = 0
        self.live.remove(buffer)
        self.released.append(buffer)

    def finish(self, counters: QueryCounters, response: bytearray | None) -> None:
        for buffer in list(self.live):
            self.release(buffer)
        counters.residual_markers = len(distinct_markers(self.released))
        if response is not None:
            counters.returned_bytes = len(response)
            counters.returned_markers = len({m.group(0) for m in MARKER_PATTERN.finditer(response)})


def decrypt_into(
    key: bytes,
    nonce: bytes,
    aad: bytes,
    ciphertext: bytes,
    tag: bytes,
    tracker: BufferTracker,
    counters: QueryCounters,
    unit: str,
) -> TrackedBuffer | None:
    """AES-GCM decryption straight into a tracked buffer.

    GCM releases plaintext before the tag is checked. The snapshot before
    finalize therefore counts that unauthenticated window as readable. On a
    failed tag the buffer is released and no output is used.
    """
    buffer = tracker.allocate(len(ciphertext) + UPDATE_INTO_SLACK)
    decryptor = Cipher(algorithms.AES(key), modes.GCM(nonce, tag)).decryptor()
    decryptor.authenticate_additional_data(aad)
    counters.ciphertext_bytes_submitted += len(ciphertext)
    written = decryptor.update_into(ciphertext, buffer.data)
    if written != len(ciphertext):
        raise RuntimeError("GCM update_into wrote an unexpected length")
    buffer.filled = written
    counters.plaintext_bytes_written += written
    tracker.snapshot(counters)
    try:
        decryptor.finalize()
    except InvalidTag:
        counters.authentication_failures += 1
        tracker.release(buffer)
        return None
    counters.authenticated_plaintext_bytes += written
    counters.decrypted_units.add(unit)
    return buffer
