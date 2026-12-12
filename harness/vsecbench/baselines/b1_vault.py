"""B1: conventional encrypted vault.

The whole source is one AES-256-GCM ciphertext under a single DEK. The DEK is
hybrid-wrapped to one (simulated) token. Every query unwraps the DEK and
decrypts the full source. This is also the positive control that deliberately
decrypts the complete synthetic source (REPRODUCIBILITY.md step 3).
"""

import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .. import hybrid_wrap
from ..token_sim import SimToken
from .common import SystemUnderTest, answer_from_records, parse_lines, response_size


class B1Vault(SystemUnderTest):
    code = "B1"
    description = "Conventional vault: single DEK, full-file AEAD, hybrid-wrapped DEK"

    def __init__(self, token_latency_ms: float = 0.0):
        self.token_latency_ms = token_latency_ms

    def prepare(self, dataset, meter):
        self.token = SimToken("B1-A", latency_ms=self.token_latency_ms, meter=meter)
        self.token.verify_pin("123456")
        self.pub = hybrid_wrap.provision(self.token)
        dek, self.nonce = AESGCM.generate_key(256), os.urandom(12)
        self.ad = b"B1|" + dataset.sha256.encode()
        self.ct = AESGCM(dek).encrypt(self.nonce, dataset.source, self.ad)
        self.wrapped = hybrid_wrap.wrap(dek, self.pub, self.ad)
        self.size = len(dataset.source)

    def query(self, q, meter):
        self.token.meter = meter  # attribute token operations to this query
        dek = hybrid_wrap.unwrap(self.wrapped, self.token, self.pub, self.ad)
        meter.key()
        meter.read_protected(len(self.ct))
        plain = AESGCM(dek).decrypt(self.nonce, self.ct, self.ad)
        with meter.plaintext((0, self.size), full_source=True):
            result = answer_from_records(q, parse_lines(plain))
        meter.response_bytes += response_size(result)
        return result
