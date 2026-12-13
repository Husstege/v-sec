import os,sys,time,json,secrets,sqlite3,threading,queue
from pathlib import Path
from types import SimpleNamespace
from processen import rk,canon,sha,utc,send,Signer,MLDSA65PublicKey,Ed25519PublicKey,require
ROLES=('A','B')
def session_nonce(task):
    return sha(canon(dict(approval=task['approval']['record'],request=task['request'])))
def decision_ad(decision):
    return sha(bytes.fromhex(decision))+rk.TARGET.encode().hex()
def db(directory):
    conn=sqlite3.connect((directory/'state.db').as_uri()+'?mode=rw',uri=True,timeout=2)
    conn.execute('PRAGMA synchronous=FULL')
    return conn
def initialize(directory,role,root):
    # Trusted provisioning. No unwrapped secret crosses this process boundary.
    directory.mkdir()
    cfg=json.loads((root/'registration.json').read_bytes())
    store=bytes.fromhex(cfg['store'])
    secret=secrets.token_bytes(32)
    import sleutels as hw
    info={}
    key=hw.role_key(role,info,directory)
    key.enroll()
    require(key.credential.public_key[3]==-7 and info['keys'][role]['registration_flags'] & 5 ==5,'registration')
    salt=secrets.token_bytes(32)
    entry=dict(label=role,role=role,salt=salt,credential_id=key.credential.credential_id,credential_public=bytes(key.credential).hex(),prf=key.prf(salt))
    info['credential']=bytes(key.credential).hex()
    doc=rk.provision_doc({role:secret},[entry],store)
    (directory/'wrapped.json').write_bytes(canon(doc))
    c=sqlite3.connect(directory/'state.db')
    c.executescript('CREATE TABLE used(id TEXT PRIMARY KEY, nonce TEXT UNIQUE, binding TEXT UNIQUE, phase TEXT NOT NULL);')
    c.close()
    keys=Signer(role)
    contrib={}
    for i in range(427,459):
        for f in rk.vsec_broker.FIELDS.values():
            name=rk.gate.unit_name(f,i)
            data=rk.gate.prf(secret,name)
            ad=canon([cfg['store'],name,role,'ingest'])
            env=rk.gate.wrap(bytes.fromhex(cfg['writer']),data,ad)
            contrib[name]={k:v.hex() for k,v in env.items()}
    packet=dict(role=role,store=cfg['store'],writer=cfg['writer'],contributions=contrib)
    send(dict(pid=os.getpid(),public=keys.pk[role].public_bytes_raw().hex(),evidence=info,packet=packet,sig=keys.sign(role,canon(packet)).hex()))
def fresh(directory,approval_id,nonce):
    c=db(directory)
    try:return c.execute('SELECT 1 FROM used WHERE id=? OR nonce=?',(approval_id,nonce)).fetchone() is None
    finally:c.close()
def reserve(directory,approval_id,nonce,binding):
    c=db(directory)
    try:
        with c:c.execute("INSERT INTO used VALUES(?,?,?,'reserved')",(approval_id,nonce,binding))
        return True
    except sqlite3.IntegrityError:return False
    finally:c.close()
def mark(directory,approval_id,binding,phase):
    c=db(directory)
    try:
        with c:
            n=c.execute("UPDATE used SET phase=? WHERE id=? AND binding=? AND phase='reserved'",(phase,approval_id,binding)).rowcount
            require(n==1,'reservation')
    finally:c.close()
class Deferred:
    def __init__(self,role,directory,store):
        self.role,self.directory,self.store,self.unwrapped=role,directory,store,0
    def release_share(self,role,name):
        require(role==self.role and name==rk.TARGET and self.unwrapped==0,'one release per worker')
        doc=json.loads((self.directory/'wrapped.json').read_bytes())
        require(doc['store_id']==self.store,'store id')
        import sleutels as hw
        self.evidence={}
        entry=doc['roles'][role][0]
        k=hw.role_key(role,self.evidence,self.directory,entry['credential_public'])
        secret=rk.open_role(doc,role,k.credential.credential_id,k.prf)
        require(secret is not None and len(secret)==32,'role key '+role+' refused')
        self.evidence['credential_hash']=sha(bytes(k.credential))
        self.unwrapped+=1
        return rk.gate.prf(secret,name)
