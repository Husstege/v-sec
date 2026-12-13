"""Local E55 experiment. Only the trusted test driver can call these functions."""
from population import ROOT, FIELDS, LIMIT, policy
import sys, os, json, sqlite3, uuid, datetime as dt, threading, multiprocessing as mp
import time, hashlib, zipfile, contextlib, secrets
from zoneinfo import ZoneInfo
import store as sealed
from pathlib import Path
from dataclasses import replace

KIT=ROOT/'base'
ARCHIVE=ROOT/'V-SEC-E53-Windows-1.2.zip'
KIT_HASH='45ee1f96f2fb3297912f0b34ec91ae1bcebf00289e4cb93c4a41f7b05332caee'
def check(ok,why):
    if not ok: raise RuntimeError(why)
def sha(b):return hashlib.sha256(b).hexdigest()
check(sha(ARCHIVE.read_bytes())==KIT_HASH,'kit hash')
with zipfile.ZipFile(ARCHIVE) as ar:
    files=[n for n in ar.namelist() if n.endswith('.py')]
    check(len(files)>20,'kit layout')
    for f in files:
        check(ar.read(f)==(KIT/f).read_bytes(),'kit changed: '+f)
sys.path.insert(0,str(KIT))
from processen import rk,canon
from experiments.approval_binding import hardware as hw
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from fido2.webauthn import AuthenticationResponse
from cryptography.exceptions import InvalidSignature
from importlib.metadata import version
check(version('fido2')=='2.2.1' and version('cryptography')=='50.0.2','dependency versions')
e34,gate=rk.e34,rk.gate
TZ=ZoneInfo('Europe/Amsterdam')
DOMAIN='vsec-e55-finance-sales-v1.1'
def day(now):return dt.datetime.fromtimestamp(now,TZ).date().isoformat()
def unit(store,i,f):return gate.unit_name(DOMAIN+'/'+store+'/'+f,int(i))
def derive(name,p,q):return gate.hkdf(rk.unit.xor(p,q),name.encode())
def der(sk):return rk.wire.public_der(sk)
def token():return uuid.uuid4().hex

def assign(path,staff,job):
    """Trusted lab administration. Never take the role from a request."""
    with tx(path) as db:
        db.execute('INSERT OR REPLACE INTO assignments VALUES (?,?,?)',(staff,job,token()))

def assignment(db,user):
    return db.execute('SELECT job,revision FROM assignments WHERE staff=?',(user,)).fetchone()

def check_assignment(db,req,used):
    entry=assignment(db,req['user'])
    if not entry:return 'unassigned'
    if req['task']['purpose'].split('/')[2:]!=list(entry):return 'job-changed'
    return policy(req['customer'],req['fields'],used,entry[0])

# E53's signed invoice slot holds a string customer ID, under a distinct type & purpose.
def issue(reg,user,key,i,fields,now,ttl=180):
    with tx(reg['path']) as db:
        job,revision=assignment(db,user) or ('unassigned','none')
    task=dict(type=DOMAIN,approval_id=token(),invoice=i,agent_label=user,
        agent_key=key.id,destination_sha256=sha(reg['dest'][user]),fields=fields,
        not_after=now+ttl,purpose='/'.join([reg['store'],day(now),job,revision]))
    return dict(task=task,proof=key.sign(task),customer=i,fields=fields[:],user=user,dest=reg['dest'][user])

def validate(reg,req,now):
    if set(req)!={'task','proof','customer','fields','user','dest'}:return 'format'
    t=req['task']
    if type(t)!=dict or set(t)!=e34.RECORD_KEYS or t['type']!=DOMAIN:return 'format'
    if type(req['customer']) is not str:return 'customer'
    if type(t['purpose']) is not str or t['purpose'].split('/')[:2]!=[reg['store'],day(now)]:return 'day'
    if type(t['not_after']) is not int or now>=t['not_after']:return 'expired'
    if t['invoice']!=req['customer'] or t['fields']!=req['fields']:return 'scope'
    if t['agent_label']!=req['user'] or t['agent_key'] not in reg['accounts'].get(req['user'],{}):return 'identity'
    if req['dest']!=reg['dest'][req['user']] or t['destination_sha256']!=sha(req['dest']):return 'destination'
    if not req['proof']:return 'key'
    cred=reg['accounts'][req['user']][t['agent_key']]
    try:
        ok,_=e34.ApprovalVerifier(cred).check(t,req['proof'])
        if not ok:return 'signature'
        ad=AuthenticationResponse.from_dict(req['proof']).response.authenticator_data
        if (int(ad.flags)&5)!=5 or ad.counter<=0:return 'verification'
    except (ValueError,TypeError,KeyError,InvalidSignature):
        return 'signature'
    return 'ok'

@contextlib.contextmanager
def tx(path):
    with contextlib.closing(sqlite3.connect(path.as_uri()+'?mode=rw',uri=True,timeout=10)) as db:
        db.execute('pragma synchronous=FULL')
        with db:
            db.execute('BEGIN IMMEDIATE')
            yield db

def init(path):
    with contextlib.closing(sqlite3.connect(path)) as db:
        db.executescript("""
        CREATE TABLE spent(id TEXT PRIMARY KEY, digest TEXT UNIQUE, staff TEXT, d TEXT, a INTEGER DEFAULT 0, b INTEGER DEFAULT 0, aborted INTEGER DEFAULT 0);
        CREATE INDEX by_day ON spent(staff,d);
        CREATE TABLE counters(k TEXT PRIMARY KEY, high INTEGER NOT NULL);
        CREATE TABLE assignments(staff TEXT PRIMARY KEY, job TEXT NOT NULL, revision TEXT NOT NULL);
        """)

def count(path,staff,now):
    with tx(path) as db:
        return db.execute('SELECT COUNT(*) FROM spent WHERE staff=? AND d=?',(staff,day(now))).fetchone()[0]

def reserve(path,reg,req,now):
    status=validate(reg,req,now)
    if status!='ok':return status
    t=req['task']
    counter=AuthenticationResponse.from_dict(req['proof']).response.authenticator_data.counter
    with tx(path) as db:
        if db.execute('SELECT 1 FROM spent WHERE id=?',(t['approval_id'],)).fetchone():return 'replay'
        old=db.execute('SELECT high FROM counters WHERE k=?',(t['agent_key'],)).fetchone()
        if old and counter<=old[0]:return 'counter'
        used=db.execute('SELECT COUNT(*) FROM spent WHERE staff=? AND d=?',(req['user'],day(now))).fetchone()[0]
        verdict=check_assignment(db,req,used)
        if verdict!='allow':return verdict
        db.execute('INSERT INTO spent(id,digest,staff,d) VALUES (?,?,?,?)',
            (t['approval_id'],sha(canon(t)),req['user'],day(now)))
        db.execute('INSERT OR REPLACE INTO counters VALUES (?,?)',(t['agent_key'],counter))
    return 'ok'

def role(channel,name,path,reg,live,folder,device,req):
    from keys55 import open_one
    entered=time.perf_counter_ns()
    now=int(time.time())
    why=validate(reg,req,now)
    if why!='ok':return why,{},{}
    t=req['task']
    col={'A':'a','B':'b'}[name]
    with tx(path) as db:
        verdict=check_assignment(db,req,0)
        if verdict!='allow':return verdict,{},{}
        marked=db.execute(f'UPDATE spent SET {col}=1 WHERE id=? AND digest=? AND staff=? AND d=? AND {col}=0 AND aborted=0',
            (t['approval_id'],sha(canon(t)),req['user'],day(now))).rowcount
    if marked!=1:return 'not-reserved-or-spent',{},{}
    opening=time.perf_counter_ns()
    secret,log=open_one(channel,folder,live,device,name,reg['store'],'Release for '+req['user'])
    opened=time.perf_counter_ns()
    why=validate(reg,req,int(time.time()))
    if why!='ok':return why,{},log
    with tx(path) as db:check(check_assignment(db,req,0)=='allow','changed assignment')
    log.update(role_open_ms=(opened-opening)/1e6,role_decisions_ms=(opening-entered+time.perf_counter_ns()-opened)/1e6)
    return 'ok',{f:gate.wrap(req['dest'],gate.prf(secret,unit(reg['store'],req['customer'],f)),
              canon([name,t,f])) for f in req['fields']},log

def delivery_gate(staged,fields):
    if set(staged)!={'A','B'} or not fields:return []
    for role in 'AB':
        if set(staged[role])!=set(fields):return []
    return [staged['A'],staged['B']]

def unseal(sk,wrap,ad):
    check(wrap['ad']==ad,'wrong associated data')
    return gate.unwrap(sk,wrap)

class Lab:
    def __init__(self,path,accounts,recipient,live,folder,store,devices):
        self.folder=folder
        self.path=path
        self.reg=dict(accounts=accounts,store=store,dest={u:der(k) for u,k in recipient.items()},path=path)
        self.devices=devices
        self.events=[]
        self.receipts={}
        self.lock=threading.Lock()
        self.live=live
        init(path)
    def ask_role(self,r,req,now):
        from keys55 import invoke
        (why,shares,log),ex=invoke(role,r,self.path,self.reg,self.live,self.folder,self.devices[r],req)
        self.events.append(dict(role=r,employee=req['task']['agent_label'],claimed=req['user'],approval=req['task']['approval_id'],reason=why,log=log,**ex))
        return why,shares
    def request(self,req,now,sk,truth,stop_after_a=False,barrier=None):
        if barrier:barrier.wait(timeout=10)
        start=time.perf_counter_ns()
        row=dict(shares=0,fields=[],ciphertext_bytes=0,plaintext_bytes=0)
        def done(reason):
            return dict(row,reason=reason,ms=round((time.perf_counter_ns()-start)/1e6,4))
        status=reserve(self.path,self.reg,req,now)
        if status!='ok':return done(status)
        staged={}
        with self.lock:
            for r in 'AB':
                status,w=self.ask_role(r,req,now)
                check(status=='ok','role '+status)
                staged[r]=w
        parts=delivery_gate(staged,req['fields'])
        check(len(parts)==2,'missing role')
        row['shares']=sum(len(p) for p in parts)
        import receipt55
        check(validate(self.reg,req,int(time.time()))=='ok','expired before release')
        with tx(self.path) as db:check(check_assignment(db,req,0)=='allow','job changed')
        rec=dict(approval=req['task']['approval_id'],private_test_key=sk.private_bytes_raw().hex(),
                 parts=receipt55.encode(parts),blocks={})
        durations={}
        for f in req['fields']:
            i=req['customer']
            u=unit(self.reg['store'],i,f)
            tick=time.perf_counter_ns()
            a,b=(unseal(sk,x[f],canon([r,req['task'],f])) for r,x in zip('AB',parts))
            unwrapped=time.perf_counter_ns()
            blob=sealed.slot(self.folder,int(i),f)
            j=sealed.ACTIVE.index(f)
            rec['blocks'][f]=dict(segment='segment-01.vsec',offset=(int(i)-1)*1024+sum(sealed.WIDTH[:j]),unit=u,block=blob.hex())
            row['ciphertext_bytes']+=len(blob)
            decrypting=time.perf_counter_ns()
            data=sealed.value(AESGCM(derive(u,a,b)).decrypt(blob[:12],blob[12:],u.encode()))
            durations[f]=dict(recipient_unwrap_ms=(unwrapped-tick)/1e6,decrypt_ms=(time.perf_counter_ns()-decrypting)/1e6)
            check(sha(data)==truth[i,f],'wrong customer value')
            row['plaintext_bytes']+=len(data)
            row['fields'].append(f)
        row['field_timings']=durations
        self.receipts[req['user']]=rec
        return done('released')
