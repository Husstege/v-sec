"""Standalone E60 SDK. No server imports."""
import http.client,json,time,os,hashlib
from pathlib import Path
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey,X25519PublicKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

def digest(b):return hashlib.sha256(b).hexdigest()
def cipher(material,info):
    return AESGCM(HKDF(hashes.SHA256(),32,None,info).derive(material))
def check(ok):
    if not ok: raise ValueError('inconsistent delivery')
def verify(proof,cfg):
    body=proof['body'].encode()
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(cfg['issuer'])).verify(bytes.fromhex(proof['signature']),b'E60/v1/'+body)
    obj=json.loads(body)
    check(all(obj[k]==cfg[k] for k in ('owner','recipient','store')))
    return obj

def unpack(result,cfg,rid,want):
    t=verify(result['receipt'],cfg)
    check(t['id']==rid==result['id'] and t['status']==result['status']=='delivered')
    check(want is not None and all(t[k]==want[k] for k in ('fields','record','task')))
    check(digest(result['envelope'].encode())==t['delivery'])
    sk=X25519PrivateKey.from_private_bytes(bytes.fromhex(cfg['private']))
    check(digest(sk.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo))==cfg['recipient'])
    r=json.loads(result['envelope'])
    check(set(r['blocks'])==set(t['fields']) and set(r['parts'])=={'A','B'})
    data={}
    for f in t['fields']:
        pieces=[]
        for role in 'AB':
            env={k:bytes.fromhex(v) for k,v in r['parts'][role][f].items()}
            check(json.loads(env['ad'])==[role,r['task'],f])
            shared=sk.exchange(X25519PublicKey.from_public_bytes(env['eph']))
            pieces.append(cipher(shared,b'vsec-release').decrypt(env['nonce'],env['ct'],env['ad']))
        key=bytes(map(int.__xor__,*pieces))
        name=("vsec-e55-finance-sales-v1.1/%s/%s/%04d"%(t['store'],f,int(t['record']))).encode()
        b=bytes.fromhex(r['blocks'][f])
        plain=cipher(key,name).decrypt(b[:12],b[12:],name)
        n=int.from_bytes(plain[:2],'little')
        check(0<n<=len(plain)-2 and not any(plain[n+2:]))
        data[f]=plain[2:2+n].decode()
    return data

class Client:
    def __init__(self,profile=None,port=None):
        self.cfg=json.loads(Path(profile or os.environ['VSEC_PROFILE']).read_bytes())
        self.conn=http.client.HTTPConnection('127.0.0.1',int(port or os.environ.get('VSEC_PORT','8760')),timeout=310)
        self.pending={}
    def close(self):self.conn.close()
    def call(self,path,payload=None):
        self.conn.request('GET' if payload is None else 'POST','/v1/'+path,
            None if payload is None else json.dumps(payload),{'Authorization':'Bearer '+self.cfg['token'],'Content-Type':'application/json'})
        r=self.conn.getresponse()
        raw=r.read()
        if r.status!=200:raise RuntimeError('Local API: '+str(r.status))
        return json.loads(raw)
    def health(self):return self.call('health')
    def request(self,task,record,fields):
        p=dict(task=task,record=record,fields=list(fields))
        r=self.call('requests',p)
        if r['status'] in ('authorized','pending_approval'):self.pending[r['id']]=p
        return r
    def status(self,rid):return self.call('requests/'+rid)
    def cancel(self,rid):return self.call('requests/'+rid+'/cancel',{})
    def verify(self,proof):return verify(proof,self.cfg)
    def receipt(self,rid):return self.verify(self.call('receipts/'+rid))
    def receive(self,rid):
        r=self.call('requests/'+rid+'/receive',{})
        if r['status']=='delivered':
            r['data']=unpack(r,self.cfg,rid,self.pending.pop(rid,None))
        return r
    def wait_and_receive(self,r,timeout=300):
        end=time.monotonic()+timeout
        while r['status']=='pending_approval':
            if time.monotonic()>=end:raise TimeoutError()
            time.sleep(.25)
            r=self.status(r['id'])
        return self.receive(r['id']) if r['status']=='authorized' else r
