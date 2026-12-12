"""B2: modern independently encrypted, random-access storage (generic reference).

The source is split into fixed-size segments, each sealed with AES-256-GCM
under one DEK, with the segment index and a final-segment flag in the
associated data (comparable to segment-based streaming AEAD). A cleartext
id -> segment index gives random access; its size is reported as index
leakage. Aggregates without a projection must scan every segment.

This is a generic reference for the B2 class. Product-specific B2 baselines
(Parquet Modular Encryption, SQLCipher) are proposed [V], not implemented.
"""

import json
import struct

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .. import hybrid_wrap
from ..token_sim import SimToken
from .common import SystemUnderTest, answer_from_records, parse_lines, response_size


class B2Segmented(SystemUnderTest):
    code = "B2"
    description = "Random-access segmented AEAD with cleartext id index"

    def __init__(self, segment_size: int = 4096, token_latency_ms: float = 0.0):
        self.segment_size = segment_size
        self.token_latency_ms = token_latency_ms

    def prepare(self, dataset, meter):
        self.token = SimToken("B2-A", latency_ms=self.token_latency_ms, meter=meter)
        self.token.verify_pin("123456")
        self.pub = hybrid_wrap.provision(self.token)
        dek = AESGCM.generate_key(256)
        self.file_ad = b"B2|" + dataset.sha256.encode()
        self.wrapped = hybrid_wrap.wrap(dek, self.pub, self.file_ad)
        src, s = dataset.source, self.segment_size
        # Segment boundaries follow record boundaries so a record never spans segments.
        self.segments, self.bounds, start = [], [], 0
        for rid, (a, b) in dataset.ranges.items():
            if b - start > s and a > start:
                self.bounds.append((start, a))
                start = a
        self.bounds.append((start, len(src)))
        aead = AESGCM(dek)
        for i, (a, b) in enumerate(self.bounds):
            ad = self.file_ad + struct.pack(">I?", i, i == len(self.bounds) - 1)
            nonce = struct.pack(">4xQ", i)
            self.segments.append(aead.encrypt(nonce, src[a:b], ad))
        self.index = {rid: self._segment_of(a) for rid, (a, _) in dataset.ranges.items()}
        meter.cleartext_index_bytes = len(json.dumps(self.index).encode())

    def _segment_of(self, offset):
        lo, hi = 0, len(self.bounds) - 1
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if self.bounds[mid][0] <= offset:
                lo = mid
            else:
                hi = mid - 1
        return lo

    def _decrypt(self, i, aead, meter):
        a, b = self.bounds[i]
        ad = self.file_ad + struct.pack(">I?", i, i == len(self.bounds) - 1)
        meter.read_protected(len(self.segments[i]))
        plain = aead.decrypt(struct.pack(">4xQ", i), self.segments[i], ad)
        return plain, meter.plaintext((a, b), full_source=(len(self.bounds) == 1))

    def query(self, q, meter):
        self.token.meter = meter  # attribute token operations to this query
        dek = hybrid_wrap.unwrap(self.wrapped, self.token, self.pub, self.file_ad)
        meter.key()
        aead = AESGCM(dek)
        if q["kind"] in ("point", "miss"):
            i = self.index.get(q["id"])
            if i is None:
                result = None  # answered from the cleartext index alone
            else:
                plain, res = self._decrypt(i, aead, meter)
                with res:
                    result = answer_from_records(q, parse_lines(plain))
        else:
            result = 0
            for i in range(len(self.segments)):
                plain, res = self._decrypt(i, aead, meter)
                with res:
                    result += answer_from_records(q, parse_lines(plain))
            meter.notes.append("aggregate scanned all segments (no projection)")
        meter.response_bytes += response_size(result)
        return result
