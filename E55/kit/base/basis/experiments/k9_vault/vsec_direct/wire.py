import hashlib
import json
import os
import uuid
from http.client import HTTPConnection
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def kdf(raw, info):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(raw)


def public_der(key):
    return key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def provision(folder, name, port, epoch, server_key):
    signer, recipient = Ed25519PrivateKey.generate(), X25519PrivateKey.generate()
    pub = signer.public_key().public_bytes_raw().hex()
    config = dict(epoch=epoch, port=port, server_key=server_key, signing=signer.private_bytes_raw().hex(),
                  receiving=recipient.private_bytes_raw().hex())
    fd = os.open(Path(folder) / (name + ".json"), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "wb") as file:
        file.write(canonical(config))
    return pub, public_der(recipient)


def signed_request(config, field):
    signer = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(config["signing"]))
    body = dict(epoch=config["epoch"], key=signer.public_key().public_bytes_raw().hex(),
                invoice=427, field=field, nonce=uuid.uuid4().hex)
    return dict(body=body, signature=signer.sign(canonical(body)).hex())


def lookup(config, field):
    msg = signed_request(config, field)
    conn = HTTPConnection("127.0.0.1",config["port"],timeout=10)
    try:
        conn.request("POST","/lookup",canonical(msg),{"Content-Type":"application/json"})
        response = conn.getresponse()
        if response.status != 200:
            raise ValueError("broker refused request")
        envelope = json.load(response)
    finally:
        conn.close()
    result = envelope["body"]
    server = Ed25519PublicKey.from_public_bytes(bytes.fromhex(config["server_key"]))
    server.verify(bytes.fromhex(envelope["signature"]), canonical(result))
    if result["request_hash"] != hashlib.sha256(canonical(msg)).hexdigest():
        raise ValueError("unbound response")
    if result["result"] == "denied":
        return "DENIED"
    private = X25519PrivateKey.from_private_bytes(bytes.fromhex(config["receiving"]))
    name = result["unit"].encode()
    shares = []
    for share in result["shares"]:
        eph = X25519PublicKey.from_public_bytes(bytes.fromhex(share["eph"]))
        aes = AESGCM(kdf(private.exchange(eph), b"vsec-release"))
        shares.append(aes.decrypt(bytes.fromhex(share["nonce"]), bytes.fromhex(share["ct"]), bytes.fromhex(share["ad"])))
    left, right = shares
    key = kdf(bytes(x ^ y for x, y in zip(left, right, strict=True)), name)
    return AESGCM(key).decrypt(bytes.fromhex(result["nonce"]), bytes.fromhex(result["ct"]), name).decode()
