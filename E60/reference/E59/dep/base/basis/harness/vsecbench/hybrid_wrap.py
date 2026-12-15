"""Hybrid X25519 + ML-KEM wrapping of a 32-byte secret to a token.

Status [G] as code, [V] as design: the KDF combiner below is a proposal
(ARCHITECTURE_PQ.md section 2.2) and has not been reviewed. It is not X-Wing.
"""

from __future__ import annotations

import os
import struct
from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import mlkem, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

FORMAT_VERSION = 1
ALG_ID = b"X25519+MLKEM768/HKDF-SHA256/AES256GCM"
MLKEM_SLOT, X25519_SLOT = 0x82, 0x83  # retired PIV slots used by convention here


@dataclass(frozen=True)
class TokenPublic:
    serial: str
    mlkem768: bytes
    x25519: bytes


def provision(token) -> TokenPublic:
    from .token_sim import KeyType
    return TokenPublic(token.serial,
                       token.generate_key(MLKEM_SLOT, KeyType.MLKEM768),
                       token.generate_key(X25519_SLOT, KeyType.X25519))


def _header(pub: TokenPublic) -> bytes:
    serial = pub.serial.encode()
    return struct.pack(">BH", FORMAT_VERSION, len(ALG_ID)) + ALG_ID + struct.pack(">H", len(serial)) + serial


def _kek(ss_m, ss_x, ct, epk, pub: TokenPublic, header: bytes) -> bytes:
    ikm = ss_m + ss_x
    info = b"vsec-pq wrap v1" + ct + epk + pub.mlkem768 + pub.x25519 + header
    return HKDF(hashes.SHA256(), 32, salt=None, info=info).derive(ikm)


def wrap(secret: bytes, pub: TokenPublic, ad: bytes) -> bytes:
    assert len(secret) == 32
    header = _header(pub)
    ss_m, ct = mlkem.MLKEM768PublicKey.from_public_bytes(pub.mlkem768).encapsulate()
    eph = x25519.X25519PrivateKey.generate()
    epk = eph.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    ss_x = eph.exchange(x25519.X25519PublicKey.from_public_bytes(pub.x25519))
    nonce = os.urandom(12)
    body = AESGCM(_kek(ss_m, ss_x, ct, epk, pub, header)).encrypt(nonce, secret, header + ad)
    return struct.pack(">H", len(header)) + header + ct + epk + nonce + body


def unwrap(blob: bytes, token, pub: TokenPublic, ad: bytes) -> bytes:
    (hlen,) = struct.unpack(">H", blob[:2])
    header, rest = blob[2:2 + hlen], blob[2 + hlen:]
    if header != _header(pub):
        raise ValueError("wrap header does not match this token or algorithm")
    ct, epk, nonce, body = rest[:1088], rest[1088:1120], rest[1120:1132], rest[1132:]
    ss_m = token.decapsulate(MLKEM_SLOT, ct)
    ss_x = token.calculate_secret(X25519_SLOT, epk)
    return AESGCM(_kek(ss_m, ss_x, ct, epk, pub, header)).decrypt(nonce, body, header + ad)
