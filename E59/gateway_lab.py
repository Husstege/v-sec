"""V-SEC Gateway, English-language synthetic simulation. No service or network endpoint."""
import argparse, datetime as dt, hashlib, json, multiprocessing as mp, os, platform
import secrets, sqlite3, sys, tempfile, time
from pathlib import Path
import cryptography
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

PINNED = "2f756f940ff9ea17e0374d6d1698b0c2878fa565867a206a358365458fa036a7"
RIGHTS = {"Sales": ("naam", "telefoon"), "Finance": ("openstaand_bedrag", "iban")}
STAFF = {"A": "Finance", "B": "Sales"}
FIELDS = {k: '"' + k + '"' for job in RIGHTS.values() for k in job}
Sign = ed25519.Ed25519PrivateKey
def require(ok, msg):
    if not ok: raise RuntimeError(msg)
def wire(doc):
    return json.dumps(doc, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
def sha(blob):
    return hashlib.sha256(blob).hexdigest()

class JsonPipe:
    """Local pipe with bounded JSON messages. Only the trusted parent sets up process handles."""
    def __init__(self, pipe):
        self.pipe=pipe
    @staticmethod
    def encode(value):
        if isinstance(value,bytes):return {"$bytes":value.hex()}
        raise TypeError("wire type")
    @staticmethod
    def decode(obj):
        if set(obj)=={"$bytes"}:return bytes.fromhex(obj["$bytes"])
        return obj
    def send(self,value):
        self.pipe.send_bytes(json.dumps(value,default=self.encode,allow_nan=False).encode())
    def recv(self):
        return json.loads(self.pipe.recv_bytes(16384),object_hook=self.decode)
    def poll(self,seconds):
        return self.pipe.poll(seconds)
    def close(self):
        self.pipe.close()

def digest(path):
    with path.open("rb") as f: return hashlib.file_digest(f, "sha256").hexdigest()
def public(key):
    return key.public_key().public_bytes_raw()
def verify(pk, sig, message):
    try:
        ed25519.Ed25519PublicKey.from_public_bytes(pk).verify(sig, message)
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False
