"""The key file of the product patch (docs/PRODUCT_KEY_PATCH_PROTOCOL.md): `start/vsec-keys.json` on the stick.

Two independent random secrets, a runtime key K_rt (32 bytes, for runtime.blob) and a storage context C_st (28 bytes,
for the DataLense packs), each wrapped per registered FIDO2 key with AES-256-GCM under its own key-encryption key, and
both KEKs derived from ONE prf output of that key, so that one touch opens both:

  KEK_rt = HKDF-SHA256(prf, salt = store id, info = "vsec-runtime-kek/v1")
  KEK_st = HKDF-SHA256(prf, salt = store id, info = "vsec-datalense-context-kek/v1")
  associated data = store id || credential id

The C# side (vsec-core-fixes/product-key/src/Mother_ui3_v3_H1D/src/Vsec.ProductKey/VsecKeyFile.cs) reads the same format.
"""

from __future__ import annotations

import json
import secrets

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

VERSION = "vsec-keys/v1"
INFO = {"runtime": b"vsec-runtime-kek/v1", "storage": b"vsec-datalense-context-kek/v1"}
SIZE = {"runtime": 32, "storage": 28}


def kek(prf: bytes, store_id: bytes, purpose: str) -> bytes:
    if len(prf) != 32:
        raise ValueError("prf output must be 32 bytes")
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=store_id, info=INFO[purpose]).derive(prf)


def provision(runtime_key: bytes, storage_context: bytes, keys: list[tuple], store_id: bytes | None = None) -> dict:
    """keys: (label, credential id, salt, prf output for that salt). Asking the key happens before, one key at a time."""
    if len(runtime_key) != 32 or len(storage_context) != 28:
        raise ValueError("runtime key 32 bytes, storage context 28 bytes")
    store_id = store_id or secrets.token_bytes(16)
    entries = []
    for label, credential_id, salt, prf in keys:
        entry = {"label": label, "credential_id": credential_id.hex(), "salt": salt.hex()}
        for purpose, secret in (("runtime", runtime_key), ("storage", storage_context)):
            nonce = secrets.token_bytes(12)
            entry[purpose] = {"nonce": nonce.hex(), "wrapped": AESGCM(kek(prf, store_id, purpose)).encrypt(
                nonce, secret, store_id + credential_id).hex()}
        entries.append(entry)
    return {"version": VERSION, "store_id": store_id.hex(), "keys": entries}


def unwrap(doc: dict, credential_id: bytes, prf: bytes, purpose: str) -> bytes | None:
    if doc.get("version") != VERSION:
        return None
    store_id = bytes.fromhex(doc["store_id"])
    for entry in doc["keys"]:
        if bytes.fromhex(entry["credential_id"]) != credential_id:
            continue
        try:
            out = AESGCM(kek(prf, store_id, purpose)).decrypt(bytes.fromhex(entry[purpose]["nonce"]),
                                                             bytes.fromhex(entry[purpose]["wrapped"]),
                                                             store_id + credential_id)
        except (InvalidTag, ValueError):
            return None
        return out if len(out) == SIZE[purpose] else None
    return None


def dumps(doc: dict) -> str:
    return json.dumps(doc, indent=2, sort_keys=True) + "\n"
