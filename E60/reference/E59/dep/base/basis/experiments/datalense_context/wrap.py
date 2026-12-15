"""A DataLense hardware context that can only be opened with a registered FIDO2 key (docs/DATALENSE_CONTEXT_PROTOCOL.md,
part B).

The context stays a random 28-byte value, but the carrier only holds it wrapped, once per registered key:

  KEK     = HKDF-SHA256(ikm = PRF output of the key for `salt`, salt = store id, info = "vsec-datalense-context-kek/v1")
  wrapped = AES-256-GCM(KEK, nonce, context, associated data = store id || credential id)

The PRF output is what WebAuthn's `prf` extension (CTAP2 `hmac-secret`, with user verification) returns; it never
leaves the key except as that output. `start/vsec-context.json` holds per key the credential id, the salt, the nonce
and the wrapped context: no secret.
"""

from __future__ import annotations

import json
import secrets
from typing import Callable

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

VERSION = "vsec-datalense-context/v1"
INFO = b"vsec-datalense-context-kek/v1"
CONTEXT_BYTES = 28

PrfFn = Callable[[bytes], bytes]          # salt (32 bytes) -> PRF output (32 bytes)


def kek(prf_output: bytes, store_id: bytes) -> bytes:
    if len(prf_output) != 32:
        raise ValueError("PRF output must be 32 bytes")
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=store_id, info=INFO).derive(prf_output)


def provision(context: bytes, keys: list[tuple], store_id: bytes | None = None) -> dict:
    """Wrap `context` for each (label, credential id, PRF function[, salt]). A salt given here was already used to ask
    the key, so that each key is asked while it is plugged in."""
    if len(context) != CONTEXT_BYTES:
        raise ValueError("context must be 28 bytes")
    store_id = store_id or secrets.token_bytes(16)
    entries = []
    for label, credential_id, prf, *given in keys:
        salt, nonce = (given[0] if given else secrets.token_bytes(32)), secrets.token_bytes(12)
        wrapped = AESGCM(kek(prf(salt), store_id)).encrypt(nonce, context, store_id + credential_id)
        entries.append({"label": label, "credential_id": credential_id.hex(), "salt": salt.hex(), "nonce": nonce.hex(),
                        "wrapped": wrapped.hex()})
    return {"version": VERSION, "store_id": store_id.hex(), "keys": entries}


def open_context(doc: dict, credential_id: bytes, prf: PrfFn) -> bytes | None:
    """The context, if `credential_id` is registered in `doc` and its key gives the right PRF output; else None."""
    if doc.get("version") != VERSION:
        return None
    store_id = bytes.fromhex(doc["store_id"])
    for entry in doc.get("keys", []):
        if bytes.fromhex(entry["credential_id"]) != credential_id:
            continue
        try:
            out = prf(bytes.fromhex(entry["salt"]))
            context = AESGCM(kek(out, store_id)).decrypt(bytes.fromhex(entry["nonce"]), bytes.fromhex(entry["wrapped"]),
                                                         store_id + credential_id)
        except (InvalidTag, ValueError):
            return None
        return context if len(context) == CONTEXT_BYTES else None
    return None


def dumps(doc: dict) -> str:
    return json.dumps(doc, indent=2, sort_keys=True) + "\n"
