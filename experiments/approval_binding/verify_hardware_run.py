"""Offline check of an E34 hardware run, from its own stdout.json and broker audit only.

  python -B -m experiments.approval_binding.verify_hardware_run results/runs/<run>

Verifies the registration and assertion as received (attestation format, AAGUID, flags, counters, RP ID hash,
challenge = SHA-256 of the canonical approval record, ES256 signature under the registered credential) and the
broker audit signatures, and compares the audit's lookups with the rows in stdout.json.
"""

import base64
import hashlib
import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fido2.cose import CoseKey
from fido2.webauthn import AttestationObject, AuthenticatorData, CollectedClientData


def b64(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def main(run_dir):
    run = Path(run_dir)
    d = json.loads((run / "stdout.json").read_text())
    rp_hash = hashlib.sha256(d["registration_options"]["rp"]["id"].encode()).digest()
    record_hash = hashlib.sha256(json.dumps(d["record"], sort_keys=True, separators=(",", ":"),
                                            ensure_ascii=False).encode()).digest()
    ao = AttestationObject(b64(d["registration_response"]["response"]["attestationObject"]))
    cred = ao.auth_data.credential_data
    reg_cd = CollectedClientData(b64(d["registration_response"]["response"]["clientDataJSON"]))
    cd = CollectedClientData(b64(d["assertion_response"]["response"]["clientDataJSON"]))
    ad = AuthenticatorData(b64(d["assertion_response"]["response"]["authenticatorData"]))
    sig = b64(d["assertion_response"]["response"]["signature"])
    try:
        CoseKey.parse(cred.public_key).verify(bytes(ad) + cd.hash, sig)
        sig_ok = True
    except Exception:
        sig_ok = False
    lines = [json.loads(x) for x in (run / "broker-audit.jsonl").read_text().splitlines()]
    pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(lines[0]["event"]["broker"]))
    canon = lambda o: json.dumps(o, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    signed = 0
    for line in lines:
        try:
            pub.verify(bytes.fromhex(line["signature"]), canon(line["event"]))
            signed += 1
        except Exception:
            pass
    audit = [(e["client"], e["result"], e["shares"], e["ciphertext_bytes"])
             for e in (x["event"] for x in lines) if e["kind"] == "lookup"]
    rows = [(r["client"], r["result"], r["shares"], r["ciphertext_bytes"]) for r in d["lookups"]]
    result = {
        "run_id": d["run_id"], "mode": d["mode"], "algorithm": d["algorithm"],
        "attestation_format": ao.fmt, "aaguid": cred.aaguid.hex(), "cose_alg": cred.public_key[3],
        "registration": {"flags": ao.auth_data.flags, "counter": ao.auth_data.counter,
                         "rp_id_hash_ok": ao.auth_data.rp_id_hash == rp_hash,
                         "challenge_matches_options": reg_cd.challenge == b64(d["registration_options"]["challenge"])},
        "assertion": {"type": cd.type, "origin": cd.origin, "flags": ad.flags, "user_present": bool(ad.flags & 0x01),
                      "user_verified": bool(ad.flags & 0x04), "counter": ad.counter,
                      "rp_id_hash_ok": ad.rp_id_hash == rp_hash,
                      "challenge_is_sha256_of_record": cd.challenge == record_hash,
                      "signature_valid_under_registered_key": sig_ok, "signature_bytes": len(sig)},
        "binding_checks_refused": sum(not v["accepted"] for v in d["binding_checks"].values()),
        "audit_lines": len(lines), "audit_lines_signed": signed, "audit_kinds": [x["event"]["kind"] for x in lines],
        "audit_lookups_equal_rows": audit == rows,
        "rows": len(rows), "released": sum(r[1] == "released" for r in rows),
        "refused_with_zero_shares_and_bytes": sum(r[1] == "denied" and r[2] == 0 and r[3] == 0 for r in rows),
    }
    print(json.dumps(result, indent=2))
    return result


if __name__ == "__main__":
    main(sys.argv[1])
