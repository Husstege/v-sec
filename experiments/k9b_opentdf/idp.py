"""Minimal OIDC issuer for the K9b test set-up (docs/K9B_OPENTDF_PROTOCOL.md). Part of the test rig, not of a product.

Discovery, JWKS and client_credentials tokens signed with RS256. With --bind-dpop, a token request that carries a
DPoP proof gets a token bound to the proof's key (cnf.jkt, RFC 9449) and token_type DPoP; the proof's signature is
checked here. Without it, every token is a plain bearer token. Clients come from a JSON file
{"client_id": {"secret": "...", "claims": {...}}}. POST /admin/disable and /admin/enable (loopback, no auth) switch
a client off and on, which is how the experiment withdraws a client at the issuer.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import sys
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature


def b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def unb64(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def jwk_thumbprint(jwk: dict) -> str:
    members = {"EC": ("crv", "kty", "x", "y"), "RSA": ("e", "kty", "n")}[jwk["kty"]]
    return b64(hashlib.sha256(json.dumps({k: jwk[k] for k in members}, separators=(",", ":"),
                                         sort_keys=True).encode()).digest())


def verify_es256(token: str, jwk: dict) -> dict:
    head, body, sig = token.split(".")
    raw = unb64(sig)
    key = ec.EllipticCurvePublicNumbers(int.from_bytes(unb64(jwk["x"]), "big"), int.from_bytes(unb64(jwk["y"]), "big"),
                                        ec.SECP256R1()).public_key()
    der = encode_dss_signature(int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big"))
    key.verify(der, f"{head}.{body}".encode(), ec.ECDSA(hashes.SHA256()))
    return json.loads(unb64(body))


class IdP:
    def __init__(self, issuer, audience, clients, key_path, bind_dpop):
        self.issuer, self.audience, self.clients, self.bind_dpop = issuer, audience, clients, bind_dpop
        self.disabled = set()
        if os.path.exists(key_path):                     # kept across restarts: the platform caches the JWKS
            self.key = serialization.load_pem_private_key(open(key_path, "rb").read(), None)
        else:
            self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            with open(key_path, "wb") as f:
                f.write(self.key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                               serialization.NoEncryption()))
        n = self.key.public_key().public_numbers()
        self.jwk = {"kty": "RSA", "use": "sig", "alg": "RS256",
                    "n": b64(n.n.to_bytes((n.n.bit_length() + 7) // 8, "big")), "e": b64(n.e.to_bytes(3, "big"))}
        self.jwk["kid"] = self.kid = jwk_thumbprint(self.jwk)[:16]

    def sign(self, claims: dict) -> str:
        head = b64(json.dumps({"alg": "RS256", "typ": "JWT", "kid": self.kid}).encode())
        body = b64(json.dumps(claims).encode())
        return f"{head}.{body}.{b64(self.key.sign(f'{head}.{body}'.encode(), padding.PKCS1v15(), hashes.SHA256()))}"

    def token(self, form, auth_header, dpop):
        cid, secret = form.get("client_id", [None])[0], form.get("client_secret", [None])[0]
        if auth_header and auth_header.startswith("Basic "):
            cid, secret = base64.b64decode(auth_header[6:]).decode().split(":", 1)
        c = self.clients.get(cid)
        if (form.get("grant_type", [""])[0] != "client_credentials" or c is None or c["secret"] != secret
                or cid in self.disabled):
            return 401, {"error": "invalid_client"}
        now = int(time.time())
        claims = {"iss": self.issuer, "aud": self.audience, "sub": cid, "azp": cid, "client_id": cid,
                  "iat": now, "exp": now + 300, "jti": uuid.uuid4().hex, **c.get("claims", {})}
        kind = "Bearer"
        if dpop and self.bind_dpop:
            jwk = json.loads(unb64(dpop.split(".")[0]))["jwk"]
            proof = verify_es256(dpop, jwk)
            if proof.get("htm") != "POST" or abs(proof.get("iat", 0) - now) > 60:
                return 400, {"error": "invalid_dpop_proof"}
            claims["cnf"] = {"jkt": jwk_thumbprint(jwk)}
            kind = "DPoP"
        return 200, {"access_token": self.sign(claims), "token_type": kind, "expires_in": 300}


def serve(port, issuer, audience, clients_file, key_path, bind_dpop):
    idp = IdP(issuer, audience, json.load(open(clients_file)), key_path, bind_dpop)
    prefix = urlparse(issuer).path

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        def send(self, code, obj):
            raw = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def body(self) -> bytes:
            if self.headers.get("Transfer-Encoding", "").lower() == "chunked":     # the Go SDK sends chunked bodies
                raw = b""
                while True:
                    size = int(self.rfile.readline().strip().split(b";")[0], 16)
                    raw += self.rfile.read(size)
                    self.rfile.readline()
                    if size == 0:
                        return raw
            return self.rfile.read(int(self.headers.get("Content-Length", 0)))

        def do_GET(self):
            if self.path == prefix + "/.well-known/openid-configuration":
                return self.send(200, {"issuer": issuer, "jwks_uri": issuer + "/protocol/openid-connect/certs",
                                       "token_endpoint": issuer + "/protocol/openid-connect/token",
                                       "authorization_endpoint": issuer + "/protocol/openid-connect/auth",
                                       "grant_types_supported": ["client_credentials"],
                                       "id_token_signing_alg_values_supported": ["RS256"],
                                       "dpop_signing_alg_values_supported": ["ES256"]})
            if self.path == prefix + "/protocol/openid-connect/certs":
                return self.send(200, {"keys": [idp.jwk]})
            self.send(404, {"error": "not found"})

        def do_POST(self):
            raw = self.body()
            if self.path.startswith("/admin/"):
                client = parse_qs(urlparse(self.path).query).get("client", [""])[0]
                (idp.disabled.add if self.path.startswith("/admin/disable") else idp.disabled.discard)(client)
                return self.send(200, {"disabled": sorted(idp.disabled)})
            if self.path != prefix + "/protocol/openid-connect/token":
                return self.send(404, {"error": "not found"})
            code, body = idp.token(parse_qs(raw.decode()), self.headers.get("Authorization"), self.headers.get("DPoP"))
            self.send(code, body)

    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("port", type=int)
    ap.add_argument("issuer")
    ap.add_argument("audience")
    ap.add_argument("clients")
    ap.add_argument("--key", default="idp-key.pem")
    ap.add_argument("--bind-dpop", action="store_true")
    a = ap.parse_args()
    serve(a.port, a.issuer, a.audience, a.clients, a.key, a.bind_dpop)
    sys.exit(0)
