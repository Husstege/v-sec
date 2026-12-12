"""Exposure counters, following REPRODUCIBILITY.md step 3.

Instrumentation coverage: only plaintext buffers that the system under test
registers through :meth:`Meter.plaintext` are counted. Memory held by Python
internals, the OS or libraries outside the registered paths is not covered.
Report this limitation with every result.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field


@dataclass
class Meter:
    protected_bytes_read: int = 0
    plaintext_bytes_produced: int = 0
    full_source_decryptions: int = 0
    keys_materialized: int = 0
    token_operations: int = 0
    simulated_token_latency_ms: float = 0.0
    response_bytes: int = 0
    resident_plaintext_bytes: int = 0
    peak_resident_plaintext_bytes: int = 0
    plaintext_ranges: set = field(default_factory=set)
    cleartext_index_bytes: int = 0
    notes: list = field(default_factory=list)

    def read_protected(self, n: int) -> None:
        self.protected_bytes_read += n

    def key(self, n: int = 1) -> None:
        self.keys_materialized += n

    def token_op(self, latency_ms: float) -> None:
        self.token_operations += 1
        self.simulated_token_latency_ms += latency_ms

    def plaintext(self, source_range: tuple[int, int], full_source: bool = False) -> "_Resident":
        start, end = source_range
        size = end - start
        self.plaintext_bytes_produced += size
        self.plaintext_ranges.add((start, end))
        if full_source:
            self.full_source_decryptions += 1
        self.resident_plaintext_bytes += size
        self.peak_resident_plaintext_bytes = max(
            self.peak_resident_plaintext_bytes, self.resident_plaintext_bytes
        )
        return _Resident(self, size)

    def unique_plaintext_bytes(self) -> int:
        covered, total, last_end = sorted(self.plaintext_ranges), 0, -1
        for start, end in covered:
            if end <= last_end:
                continue
            total += end - max(start, last_end)
            last_end = end
        return total

    def snapshot(self) -> dict:
        return {
            "protected_bytes_read": self.protected_bytes_read,
            "plaintext_bytes_produced": self.plaintext_bytes_produced,
            "unique_plaintext_bytes": self.unique_plaintext_bytes(),
            "full_source_decryptions": self.full_source_decryptions,
            "keys_materialized": self.keys_materialized,
            "token_operations": self.token_operations,
            "simulated_token_latency_ms": self.simulated_token_latency_ms,
            "response_bytes": self.response_bytes,
            "peak_resident_plaintext_bytes": self.peak_resident_plaintext_bytes,
            "cleartext_index_bytes": self.cleartext_index_bytes,
            "notes": list(self.notes),
        }


class _Resident:
    """Marks plaintext as resident until released (context manager)."""

    def __init__(self, meter: Meter, size: int):
        self._meter, self._size, self._open = meter, size, True

    def release(self) -> None:
        if self._open:
            self._meter.resident_plaintext_bytes -= self._size
            self._open = False

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.release()


class Stopwatch:
    def __enter__(self):
        self.start = time.perf_counter_ns()
        return self

    def __exit__(self, *exc):
        self.elapsed_ms = (time.perf_counter_ns() - self.start) / 1e6
