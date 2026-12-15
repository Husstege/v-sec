"""Versioned share envelope for the VSEC-PQ software research prototype."""

from dataclasses import dataclass
from enum import IntEnum
from hashlib import sha256, sha3_256
from hmac import compare_digest
import os
from struct import Struct

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import mlkem, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .hybrid_wrap import MLKEM_SLOT, X25519_SLOT, TokenPublic


_HEADER = Struct(">4sBBBBBB32s")
_OBJECT = Struct(">QQB")
_MAGIC = b"VSPQ"
FORMAT_VERSION = 2
_KEM_ID = 1  # ML-KEM-768 + X25519 with the X-Wing combiner
_WRAP_ID = 1  # HKDF-SHA256 + AES-256-GCM
_MLKEM_CT_SIZE = 1088
_KEM_CT_SIZE = _MLKEM_CT_SIZE + 32
_NONCE_SIZE = 12
_SHARE_SIZE = 32
_TAG_SIZE = 16
_XWING_LABEL = bytes.fromhex("5c2e2f2f5e5c")
_DOMAIN = b"VSEC-PQ share wrap v2\x00"
WRAP_SIZE = _HEADER.size + _KEM_CT_SIZE + _NONCE_SIZE + _SHARE_SIZE + _TAG_SIZE


class Role(IntEnum):
    A = 1
    B = 2
    C = 3
    W = 4


class ObjectKind(IntEnum):
    FRAGMENT = 1
    PROJECTION = 2


def _label(value: str) -> bytes:
    if not isinstance(value, str):
        raise ValueError("Binding labels must be text")
    raw = value.encode("utf-8")
    if not 1 <= len(raw) <= 255:
        raise ValueError("Binding labels must contain 1 to 255 UTF-8 bytes")
    return bytes([len(raw)]) + raw


@dataclass(frozen=True)
class ShareBinding:
    dataset: str
    version: int
    object_id: int
    kind: ObjectKind
    context: str
    dialect: str
    policy_class: str
    profile: str
    role: Role

    def associated_data(self) -> bytes:
        for value in (self.version, self.object_id):
            if type(value) is not int or not 0 <= value < 2**64:
                raise ValueError("Version and object ID must be unsigned 64-bit integers")
        if not isinstance(self.kind, ObjectKind) or not isinstance(self.role, Role):
            raise ValueError("Unknown object kind or role")
        identity = _OBJECT.pack(self.version, self.object_id, self.kind)
        labels = (self.dataset, self.context, self.dialect, self.policy_class, self.profile)
        return identity + b"".join(_label(value) for value in labels)


def recipient_fingerprint(pub: TokenPublic) -> bytes:
    if len(pub.mlkem768) != 1184 or len(pub.x25519) != 32:
        raise ValueError("Wrong size for recipient public keys")
    return sha256(pub.mlkem768 + pub.x25519).digest()


def _header(pub: TokenPublic, role: Role) -> bytes:
    return _HEADER.pack(_MAGIC, FORMAT_VERSION, _KEM_ID, _WRAP_ID, role,
                        MLKEM_SLOT, X25519_SLOT, recipient_fingerprint(pub))


def _key(ss_mlkem: bytes, ss_x25519: bytes, kem_ct: bytes, pub: TokenPublic, header: bytes) -> bytes:
    # draft-connolly-cfrg-xwing-kem-11 §5.3. Token slots provide the two secrets separately.
    ephemeral_public = kem_ct[_MLKEM_CT_SIZE:]
    shared = sha3_256(ss_mlkem + ss_x25519 + ephemeral_public + pub.x25519 + _XWING_LABEL).digest()
    return HKDF(hashes.SHA256(), _SHARE_SIZE, salt=None,
                info=_DOMAIN + header + kem_ct).derive(shared)


def wrap_share(share: bytes, recipient: TokenPublic, binding: ShareBinding) -> bytes:
    """Wrap one role's share to one provisioned recipient and object."""
    if not isinstance(share, bytes) or len(share) != _SHARE_SIZE:
        raise ValueError("Expected a 32-byte share")
    fields = binding.associated_data()
    header = _header(recipient, binding.role)
    ss_mlkem, mlkem_ct = mlkem.MLKEM768PublicKey.from_public_bytes(recipient.mlkem768).encapsulate()
    ephemeral = x25519.X25519PrivateKey.generate()
    ss_x25519 = ephemeral.exchange(x25519.X25519PublicKey.from_public_bytes(recipient.x25519))
    kem_ct = mlkem_ct + ephemeral.public_key().public_bytes_raw()
    nonce = os.urandom(_NONCE_SIZE)
    body = AESGCM(_key(ss_mlkem, ss_x25519, kem_ct, recipient, header)).encrypt(
        nonce, share, header + fields,
    )
    return header + kem_ct + nonce + body


def unwrap_share(blob: bytes, token, recipient: TokenPublic, binding: ShareBinding) -> bytes:
    """Unwrap against identity and context obtained from trusted caller state."""
    fields = binding.associated_data()
    header = _header(recipient, binding.role)
    if token.serial != recipient.serial or len(blob) != WRAP_SIZE:
        raise ValueError("Wrong token or share envelope size")
    if not compare_digest(header, blob[:_HEADER.size]):
        raise ValueError("Share envelope header mismatch")
    ct_end = _HEADER.size + _KEM_CT_SIZE
    nonce_end = ct_end + _NONCE_SIZE
    kem_ct = blob[_HEADER.size:ct_end]
    ss_mlkem = token.decapsulate(MLKEM_SLOT, kem_ct[:_MLKEM_CT_SIZE])
    ss_x25519 = token.calculate_secret(X25519_SLOT, kem_ct[_MLKEM_CT_SIZE:])
    return AESGCM(_key(ss_mlkem, ss_x25519, kem_ct, recipient, header)).decrypt(
        blob[ct_end:nonce_end], blob[nonce_end:], header + fields,
    )
