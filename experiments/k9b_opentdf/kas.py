"""A client for the OpenTDF Key Access Server that builds the rewrap request itself (docs/K9B_OPENTDF_PROTOCOL.md).

The Go SDK chooses the session key and signs internally; this client lets the experiment choose who signs the
signed request token (SRT), which key the data key is wrapped to (clientPublicKey), and whether a DPoP proof is
sent, and it keeps the raw request and response. Formats follow the platform at the protocol's commit:
service/kas/kas.proto (UnsignedRewrapRequest, RewrapResponse) and sdk/kas_client.go (getRewrapRequest).
"""

from __future__ import annotations

import base64
import hashlib
import json
import time
import uuid
import zipfile
from dataclasses import dataclass, field
from http.client import HTTPConnection
from urllib.parse import urlparse

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

REWRAP_PATH = "/kas.AccessService/Rewrap"


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def ec_jwk(key: ec.EllipticCurvePrivateKey) -> dict:
    n = key.public_key().public_numbers()
    return {"kty": "EC", "crv": "P-256", "x": b64u(n.x.to_bytes(32, "big")), "y": b64u(n.y.to_bytes(32, "big"))}


def es256_jwt(header: dict, claims: dict, key: ec.EllipticCurvePrivateKey) -> str:
    head = b64u(json.dumps(header, separators=(",", ":")).encode())
    body = b64u(json.dumps(claims, separators=(",", ":")).encode())
    r, s = decode_dss_signature(key.sign(f"{head}.{body}".encode(), ec.ECDSA(hashes.SHA256())))
    return f"{head}.{body}.{b64u(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}"


def dpop_proof(key: ec.EllipticCurvePrivateKey, method: str, url: str, access_token: str | None = None) -> str:
    claims = {"jti": uuid.uuid4().hex, "htm": method, "htu": url, "iat": int(time.time())}
    if access_token:
        claims["ath"] = b64u(hashlib.sha256(access_token.encode()).digest())
    return es256_jwt({"typ": "dpop+jwt", "alg": "ES256", "jwk": ec_jwk(key)}, claims, key)


@dataclass
class Tdf:
    manifest: dict
    payload: bytes
    size: int

    @classmethod
    def read(cls, path) -> "Tdf":
        with zipfile.ZipFile(path) as z:
            return cls(json.loads(z.read("0.manifest.json")), z.read("0.payload"), sum(i.compress_size for i in z.infolist()))

    def open(self, dek: bytes) -> bytes:
        out, offset = b"", 0
        for seg in self.manifest["encryptionInformation"]["integrityInformation"]["segments"]:
            chunk = self.payload[offset:offset + seg["encryptedSegmentSize"]]
            offset += seg["encryptedSegmentSize"]
            out += AESGCM(dek).decrypt(chunk[:12], chunk[12:], None)
        return out


@dataclass
class Party:
    """Whoever sends a rewrap request: the keys it holds and the token it presents."""
    name: str
    dpop_key: ec.EllipticCurvePrivateKey = field(default_factory=lambda: ec.generate_private_key(ec.SECP256R1()))
    session_key: rsa.RSAPrivateKey = field(default_factory=lambda: rsa.generate_private_key(public_exponent=65537,
                                                                                           key_size=2048))

    def session_pem(self) -> str:
        return self.session_key.public_key().public_bytes(serialization.Encoding.PEM,
                                                          serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def get_token(token_url: str, client: str, secret: str, dpop_key: ec.EllipticCurvePrivateKey | None) -> dict:
    u = urlparse(token_url)
    headers = {"Content-Type": "application/x-www-form-urlencoded",
               "Authorization": "Basic " + base64.b64encode(f"{client}:{secret}".encode()).decode()}
    if dpop_key is not None:
        headers["DPoP"] = dpop_proof(dpop_key, "POST", token_url)
    conn = HTTPConnection(u.hostname, u.port, timeout=10)
    try:
        conn.request("POST", u.path, b"grant_type=client_credentials", headers)
        r = conn.getresponse()
        return dict(status=r.status, **json.loads(r.read()))
    finally:
        conn.close()


def rewrap_request(base_url: str, tdf: Tdf, token: dict, *, srt_key, dpop_key=None, wrap_to_pem: str) -> dict:
    """The complete HTTP request: method, path, headers and body, as it goes on the wire."""
    ei = tdf.manifest["encryptionInformation"]
    kao = dict(ei["keyAccess"][0])
    unsigned = {"clientPublicKey": wrap_to_pem,
                "requests": [{"algorithm": "rsa:2048", "policy": {"id": "policy", "body": ei["policy"]},
                              "keyAccessObjects": [{"keyAccessObjectId": "kao-0", "keyAccessObject": kao}]}]}
    now = int(time.time())
    srt = es256_jwt({"alg": "ES256", "typ": "JWT"}, {"requestBody": json.dumps(unsigned), "iat": now, "exp": now + 60},
                    srt_key)
    headers = {"Content-Type": "application/json",
               "Authorization": f"{token['token_type']} {token['access_token']}"}
    if dpop_key is not None:
        headers["DPoP"] = dpop_proof(dpop_key, "POST", base_url + REWRAP_PATH, token["access_token"])
    return {"method": "POST", "path": REWRAP_PATH, "headers": headers,
            "body": json.dumps({"signedRequestToken": srt}).encode()}


def send(base_url: str, request: dict) -> tuple[int, bytes]:
    u = urlparse(base_url)
    conn = HTTPConnection(u.hostname, u.port, timeout=20)
    try:
        conn.request(request["method"], request["path"], request["body"], request["headers"])
        r = conn.getresponse()
        return r.status, r.read()
    finally:
        conn.close()


def unwrap(status: int, raw: bytes, session_key: rsa.RSAPrivateKey | None) -> tuple[str, bytes | None]:
    """Result of one rewrap: ('permit', data key) if this session key can open what the KAS returned."""
    if status != 200:
        return f"http {status}", None
    result = json.loads(raw)["responses"][0]["results"][0]
    if result.get("status") != "permit":
        return result.get("status", "?") + ": " + result.get("error", ""), None
    if session_key is None:
        return "permit", None
    wrapped = base64.b64decode(result["kasWrappedKey"])
    return "permit", session_key.decrypt(wrapped, padding.OAEP(mgf=padding.MGF1(hashes.SHA1()), algorithm=hashes.SHA1(),
                                                                 label=None))
