"""Offline VSEC research evidence verifier. Supply trusted keys separately."""
import argparse
import hashlib
import json
import re
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey


def check(condition, message):
    if not condition:
        raise ValueError(message)


def fields(obj, names):
    check(isinstance(obj, dict) and set(obj) == set(names.split()), "unexpected fields")


def unique(pairs):
    result = {}
    for key, value in pairs:
        check(key not in result, "duplicate JSON key")
        result[key] = value
    return result


def load(path):
    return json.loads(path.read_bytes(), object_pairs_hook=unique)


def encode(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def binary(value, size):
    check(isinstance(value, str) and len(value) == 2 * size and re.fullmatch("[0-9a-f]+", value),
          "invalid binary field")
    return bytes.fromhex(value)


def digest(raw):
    return hashlib.sha256(raw).digest()


def signature(key, message, sig):
    MLDSA65PublicKey.from_public_bytes(binary(key, 1952)).verify(binary(sig, 3309), encode(message))


def verify_signed_log_entry(proof, trust):
    fields(proof, "entry opening head")
    entry, opening, head = (proof[k] for k in ("entry", "opening", "head"))
    fields(entry, "c sigs")
    fields(entry["sigs"], "A B")
    fields(opening, "decision salt")
    decision = opening["decision"]
    fields(decision, "requester region unit version nonce contract_sha256 config_sha256")
    for key in ("unit", "version"):
        check(type(decision[key]) is int and decision[key] >= 0, "invalid integer")
    for key in ("region", "requester"):
        check(isinstance(decision[key], str) and decision[key], "invalid name")
    binary(decision["nonce"], 8)
    for key in ("contract_sha256", "config_sha256"):
        binary(decision[key], 32)
        check(decision[key] == trust[key], "unexpected contract or configuration")
    check(binary(entry["c"], 32) == digest(encode(decision) + binary(opening["salt"], 32)), "opening mismatch")
    keys = [trust[k] for k in ("A", "B", "log")]
    check(len(set(keys)) == 3, "roles require distinct keys")
    for role in ("A", "B"):
        signature(trust[role], {"c": entry["c"]}, entry["sigs"][role])
    fields(head, "root size leaves sig")
    leaves = head["leaves"]
    check(isinstance(leaves, list) and type(head["size"]) is int and len(leaves) == head["size"] > 0,
          "invalid tree size")
    check(digest(encode(entry)).hex() in leaves, "absent log entry")
    level = [digest(b"\x00" + binary(leaf, 32)) for leaf in leaves]
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [digest(b"\x01" + level[i] + level[i + 1]) for i in range(0, len(level), 2)]
    check(level[0] == binary(head["root"], 32), "log root mismatch")
    signature(trust["log"], {"size": head["size"], "root": head["root"]}, head["sig"])
    return decision


def verdict(entry_status, delivery, **details):
    return {"schema_version": 2, "cosigned_log_entry": entry_status, "policy_compliance": "not_evaluated",
            "delivery": delivery, **details}


def verify(bundle, trust, payload):
    try:
        check(isinstance(bundle, dict) and "approval" in bundle and set(bundle) <= {"approval", "receipt"},
              "unknown evidence format")
        decision = verify_signed_log_entry(bundle["approval"], trust)
    except (ValueError, KeyError, TypeError, InvalidSignature) as error:
        return verdict("invalid", "unproven", reason=str(error) or "bad signature"), 1
    if "receipt" not in bundle:
        return verdict("verified", "unproven"), 0
    try:
        receipt = bundle["receipt"]
        fields(receipt, "body signature")
        body = receipt["body"]
        fields(body, "type commitment recipient bytes sha256")
        recipient = decision["requester"]
        check(body["type"] == "vsec-research-received/v1" and body["recipient"] == recipient and
              body["commitment"] == bundle["approval"]["entry"]["c"], "wrong receipt binding")
        key = trust["recipients"][recipient]
        check(key not in [trust[k] for k in ("A", "B", "log")], "recipient key reused")
        binary(body["sha256"], 32)
        check(type(body["bytes"]) is int and body["bytes"] >= 0, "invalid byte count")
        signature(key, body, receipt["signature"])
        if payload is not None:
            check(body["bytes"] == len(payload) and body["sha256"] == digest(payload).hex(), "payload mismatch")
        return verdict("verified", "recipient_attested", payload_checked=payload is not None), 0
    except (ValueError, KeyError, TypeError, InvalidSignature) as error:
        return verdict("verified", "invalid_receipt", reason=str(error) or "bad signature"), 1


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("proof", type=Path)
    parser.add_argument("--trust", required=True, type=Path)
    parser.add_argument("--payload", type=Path)
    args = parser.parse_args()
    try:
        result, code = verify(load(args.proof), load(args.trust), args.payload.read_bytes() if args.payload else None)
    except (ValueError, OSError, RecursionError) as error:
        result, code = verdict("unverified", "unproven", reason=str(error)), 1
    print(json.dumps(result))
    raise SystemExit(code)
