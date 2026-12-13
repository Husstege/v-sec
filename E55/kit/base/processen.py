import os,sys,uuid,json,secrets,hashlib,time,datetime as dt,subprocess,tempfile
from pathlib import Path
from types import SimpleNamespace
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey,MLDSA65PublicKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey,Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
sys.path.insert(0,str(Path(__file__).resolve().parent/'basis'))
from experiments.product_key import role_keys as rk

here=Path(__file__).resolve()
work=here.parent
tool=work/'build'/'tool'/'bin'/'Tool.dll'
media=work/'build'/'media'/'bin'/'Vsec.MediaChunkPack.dll'
def require(ok,why):
    if not ok: raise ValueError(why)
def canon(obj):return json.dumps(obj,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()
def sha(b):return hashlib.sha256(b).hexdigest()
def utc():return dt.datetime.now(dt.timezone.utc).isoformat()
def send(obj):print(json.dumps(obj,default=str),flush=True)
class Signer:
    def __init__(self,role):
        self.role=role
        self.sk=MLDSA65PrivateKey.generate()
        self.pk={role:self.sk.public_key()}
    def sign(self,role,msg):
        require(role==self.role,'role')
        return self.sk.sign(msg)
    def valid(self,role,msg,sig):
        try:self.pk[role].verify(sig,msg)
        except Exception:return False
        return True
