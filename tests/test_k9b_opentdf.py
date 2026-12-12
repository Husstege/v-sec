"""K9b helpers: JWT/DPoP construction and the minimal issuer. The full comparison needs OpenTDF binaries and
PostgreSQL and is run with experiments.k9b_opentdf.run, not here."""

import base64
import json
import subprocess
import sys

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from experiments.k9b_opentdf import kas
from experiments.k9b_opentdf.run import ROOT, Otdf, free_port


def _b64d(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def test_es256_jwt_verifies_with_its_key():
    key = ec.generate_private_key(ec.SECP256R1())
    token = kas.es256_jwt({"typ": "x"}, {"a": 1}, key)
    head, body, sig = token.split(".")
    raw = _b64d(sig)
    assert len(raw) == 64
    der = encode_dss_signature(int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big"))
    key.public_key().verify(der, f"{head}.{body}".encode(), ec.ECDSA(hashes.SHA256()))
    assert json.loads(_b64d(body)) == {"a": 1}


def test_dpop_proof_names_method_url_and_token_hash():
    key = ec.generate_private_key(ec.SECP256R1())
    proof = kas.dpop_proof(key, "POST", "http://h/x", "tok")
    head, body, _ = proof.split(".")
    h, c = json.loads(_b64d(head)), json.loads(_b64d(body))
    assert h["typ"] == "dpop+jwt" and h["jwk"]["kty"] == "EC"
    assert c["htm"] == "POST" and c["htu"] == "http://h/x" and c["ath"] and c["jti"]


def test_issuer_binds_dpop_only_when_asked(tmp_path):
    clients = tmp_path / "clients.json"
    clients.write_text(json.dumps({"Grok": {"secret": "s", "claims": {}}}))
    for bind in (False, True):
        port = free_port()
        issuer = f"http://127.0.0.1:{port}/auth/realms/t"
        cmd = [sys.executable, "-B", "-m", "experiments.k9b_opentdf.idp", str(port), issuer, "aud", str(clients),
               "--key", str(tmp_path / f"k{bind}.pem")] + (["--bind-dpop"] if bind else [])
        proc = subprocess.Popen(cmd, cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            Otdf.wait(issuer + "/.well-known/openid-configuration", seconds=15)
            key = ec.generate_private_key(ec.SECP256R1())
            url = issuer + "/protocol/openid-connect/token"
            out = kas.get_token(url, "Grok", "s", key)
            assert out["status"] == 200
            claims = json.loads(_b64d(out["access_token"].split(".")[1]))
            assert claims["azp"] == "Grok"
            assert ("cnf" in claims) is bind
            assert kas.get_token(url, "Grok", "wrong", key)["status"] == 401
        finally:
            proc.terminate()
            proc.wait(10)
