"""Verify the frozen public sources before importing the E59 cryptographic functions."""
from pathlib import Path
import hashlib, json, sys
HOME = Path(__file__).resolve().parents[1]
REF = HOME / "reference" / "E59"
def sha(b):
    return hashlib.sha256(b).hexdigest()
def wire(x):
    return json.dumps(x, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()
def inventory():
    listing = (REF / 'FILES.sha256').read_bytes()
    if sha(listing) != '4ae8221af14c2bafcd6cdef3001b5b50038677eb1c188a89f4b1dd7d4ef2718e':
        raise RuntimeError('Unexpected E59 manifest')
    expected = {p:h for h,p in (s.split('  ',1) for s in listing.decode().splitlines())}
    actual = {f.relative_to(REF).as_posix():sha(f.read_bytes()) for f in REF.rglob('*')
              if f.is_file() and f != REF / 'FILES.sha256'}
    if expected != actual or len(actual)!=85:
        raise RuntimeError('Modified E59 reference')
    return len(actual)
sys.dont_write_bytecode=True
inventory()
sys.path.insert(0,str(REF))
import sealed
from sealed import gate, unit, derive, store
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import serialization
def der(pub):
    return pub.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
def signed(sk,doc):
    raw=wire(doc)
    return dict(body=raw.decode(),signature=sk.sign(b'E60/v1/'+raw).hex())
def verify(pk,proof):
    raw=proof['body'].encode()
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(pk)).verify(bytes.fromhex(proof['signature']),b'E60/v1/'+raw)
    return json.loads(raw)
def public(sk):
    return sk.public_key().public_bytes_raw().hex()
