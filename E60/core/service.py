"""Synthetic-only E60. Software roles share one process. No production trust boundary."""
import contextlib, datetime as dt, json, os, secrets, sqlite3, time, threading
from pathlib import Path
from zoneinfo import ZoneInfo
from .base import (wire, sha, unit, gate, derive, store, sealed, AESGCM, signed, verify,
                   Ed25519PrivateKey, X25519PrivateKey, public, der)
TZ=ZoneInfo('Europe/Amsterdam')
RULES={
    'sales':('customer_contact',['naam','telefoon']),
    'finance':('customer_finance',['openstaand_bedrag','iban']),
    'assistant':('invoice_status',['payment_status']),
    'planner':('workshop_plan',['code','days','workshop','capacity'])}
WIDTH=dict(zip(store.NAMES,store.WIDTH)) | dict(payment_status=48,code=48,days=48,workshop=48,capacity=48)
def values(i):
    return dict(naam=f'Test Customer {i:08d}',telefoon=f'NO-CALL-{i:08d}',openstaand_bedrag=f'{i}.00',
        iban=f'TEST-IBAN-{i:08d}',payment_status='PAID' if i%2 else 'OPEN',code=f'P{i:03}',
        days=['MO WE','TU TH','MO FR'][i%3],workshop=f'W{(i-1)%10+1:02}',capacity=str(1+i%3),
        restricted=f'RESTRICTED-{i:08d}')
def allowed(task):
    name,fields=RULES[task['owner']]
    want=task['fields']
    return (task['task']==name and bool(want) and len(want)==len(set(want)) and
        set(want)<=set(fields) and 1<=int(task['record'])<=(500 if task['owner']=='planner' else 512))
def today():
    return dt.datetime.now(TZ).date().isoformat()
def write_new(path,x):
    with path.open('x',encoding='utf8') as f:
        json.dump(x,f,indent=2)

def init(folder,auto=False,cap=200):
    folder=Path(folder)
    folder.mkdir(parents=True,exist_ok=False)
    (folder/'clients').mkdir()
    store_id=secrets.token_hex(16)
    root=[os.urandom(32),os.urandom(32)]
    approver=Ed25519PrivateKey.generate()
    issuer=Ed25519PrivateKey.generate()
    identities={}
    for owner in RULES:
        sk=X25519PrivateKey.generate()
        dest=der(sk.public_key())
        token=secrets.token_hex(32)
        identities[sha(token.encode())]=dict(owner=owner,dest=dest.hex())
        write_new(folder/'clients'/(owner+'.json'),dict(owner=owner,token=token,private=sk.private_bytes_raw().hex(),
                   recipient=sha(dest),issuer=public(issuer),store=store_id))
    write_new(folder/'operator.json',dict(private=approver.private_bytes_raw().hex()))
    cfg=dict(roots=[v.hex() for v in root],issuer=issuer.private_bytes_raw().hex(),approval=public(approver),
             clients=identities,store=store_id,auto=auto,cap=cap)
    with sqlite3.connect(folder/'ledger.db') as db:
        db.executescript('''
          PRAGMA journal_mode=WAL;
          CREATE TABLE meta(store TEXT PRIMARY KEY);
          CREATE TABLE req(id TEXT PRIMARY KEY,owner TEXT,task TEXT,state TEXT,approval TEXT,receipt TEXT);
          CREATE TABLE used(id TEXT PRIMARY KEY,owner TEXT,day TEXT);
          CREATE INDEX totals ON used(owner,day);
          CREATE TABLE blocks(n INTEGER,f TEXT,data BLOB,PRIMARY KEY(n,f));
        ''')
        db.execute('INSERT INTO meta VALUES(?)',(store_id,))
        for i in range(1,513):
            for f,v in values(i).items():
                name=unit(store_id,str(i),f)
                key=derive(name,*(gate.prf(r,name) for r in root))
                data=v.encode()
                raw=len(data).to_bytes(2,'little')+data+bytes(WIDTH[f]-30-len(data))
                iv=os.urandom(12)
                blob=iv+AESGCM(key).encrypt(iv,raw,name.encode())
                db.execute('INSERT INTO blocks VALUES(?,?,?)',(i,f,blob))
    db.close()
    write_new(folder/'service.json',cfg)

class Missing(Exception): pass
class Session:
    def __init__(self,folder):
        self.home=Path(folder).resolve()
        self.cfg=json.loads((self.home/'service.json').read_bytes())
        self.signer=Ed25519PrivateKey.from_private_bytes(bytes.fromhex(self.cfg['issuer']))
        self.roots=[bytes.fromhex(x) for x in self.cfg['roots']]
        if len(set(self.roots))!=2 or len(self.roots)!=2: raise ValueError('roles')
        self.auto=None
        if self.cfg['auto']:
            self.auto=operator(self.home)
        self.bridge=None
        self.read_count=0
        self.lock=threading.RLock()
        self.db=sqlite3.connect((self.home/'ledger.db').as_uri()+'?mode=rw',uri=True,timeout=10,check_same_thread=False)
        self.db.row_factory=sqlite3.Row
        self.db.execute('PRAGMA synchronous=FULL')
    def close(self):
        self.db.close()
    @contextlib.contextmanager
    def transaction(self):
        with self.lock,self.db as db:
            db.execute('BEGIN IMMEDIATE')
            if db.execute('SELECT store FROM meta').fetchone()[0]!=self.cfg['store']:
                raise ValueError('store')
            yield db
    def auth(self,token):
        return self.cfg['clients'].get(sha(token.encode()))
    def request(self,client,payload):
        rid=secrets.token_hex(16)
        task=dict(**payload,id=rid,owner=client['owner'],recipient=sha(bytes.fromhex(client['dest'])),
                  expires=int(time.time())+300,store=self.cfg['store'])
        state='pending_approval' if allowed(task) else 'denied'
        approval=None
        if state=='pending_approval' and self.auto:
            approval=wire(signed(self.auto,task)).decode()
            state='authorized'
        with self.transaction() as db:
            db.execute('INSERT INTO req VALUES(?,?,?,?,?,NULL)',(rid,client['owner'],wire(task).decode(),state,approval))
            if state=='denied':return self.finish(db,task,state)
        return dict(id=rid,status=state)
    def finish(self,db,t,status,payload='',reads=None):
        reads=reads or []
        proof=signed(self.signer,dict(**t,status=status,reads=reads,bytes=sum(q['size'] for q in reads),
            delivery=sha(payload.encode()) if payload else None,mode='simulation' if not self.bridge else self.bridge.mode))
        db.execute('UPDATE req SET state=?,receipt=? WHERE id=?',(status,wire(proof).decode(),t['id']))
        out=dict(id=t['id'],status=status,receipt=proof)
        if payload:out['envelope']=payload
        return out
    def action(self,c,rid,op):
        with self.transaction() as db:
            row=db.execute('SELECT * FROM req WHERE id=? AND owner=?',(rid,c['owner'])).fetchone()
            if not row:raise Missing()
            t=json.loads(row['task'])
            status=row['state']
            if t['id']!=rid or t['owner']!=c['owner'] or t['store']!=self.cfg['store'] or t['recipient']!=sha(bytes.fromhex(c['dest'])):
                raise ValueError('binding')
            if status in ('authorized','pending_approval') and t['expires']<=time.time():
                return self.finish(db,t,'expired')
            if op=='receipt':
                if not row['receipt']:raise Missing()
                return json.loads(row['receipt'])
            if op=='status':return dict(id=rid,status=status)
            if op=='cancel' and status in ('pending_approval','authorized'):
                return self.finish(db,t,'cancelled')
            if op!='receive' or status!='authorized':
                return dict(id=rid,status='already_used' if status=='delivered' else status)
            proof=json.loads(row['approval'])
            if verify(self.cfg['approval'],proof)!=t or not allowed(t):raise ValueError('approval')
            day=today()
            count=db.execute('SELECT count(*) FROM used WHERE owner=? AND day=?',(c['owner'],day)).fetchone()[0]
            if count>=self.cfg['cap']:return self.finish(db,t,'limit')
            db.execute('INSERT INTO used VALUES(?,?,?)',(rid,c['owner'],day))
            if self.bridge:
                reply,reads=self.bridge.release(c,t)
            else:
                reply,reads=self.release(db,c,t,proof)
            if t['expires']<=time.time() or today()!=day:
                return self.finish(db,t,'expired',reads=reads)
            return self.finish(db,t,'delivered',wire(reply).decode(),reads)
    def release(self,db,c,t,proof):
        blocks,parts,reads={},{},[]
        for role,secret in zip('AB',self.roots,strict=True):
            if verify(self.cfg['approval'],proof)!=t or not allowed(t) or t['expires']<=time.time():
                raise ValueError('role')
            one={}
            for f in t['fields']:
                name=unit(t['store'],t['record'],f)
                share=gate.prf(secret,name)
                one[f]=gate.wrap(bytes.fromhex(c['dest']),share,wire([role,t,f]))
            parts[role]=sealed.receipt55.encode([one])[0]
        if set(parts)!={'A','B'}:raise ValueError('roles')
        for f in t['fields']:
            blob=db.execute('SELECT data FROM blocks WHERE n=? AND f=?',(int(t['record']),f)).fetchone()[0]
            if len(blob)!=WIDTH[f]: raise ValueError('slot')
            self.read_count+=1
            blocks[f]=blob.hex()
            reads.append(dict(field=f,size=len(blob)))
        return dict(blocks=blocks,parts=parts,task=t),reads

def operator(path):
    return Ed25519PrivateKey.from_private_bytes(bytes.fromhex(json.loads((Path(path)/'operator.json').read_bytes())['private']))
def decide(session,rid,approve,key):
    if public(key)!=session.cfg['approval']:raise ValueError('operator')
    with session.transaction() as db:
        row=db.execute('SELECT * FROM req WHERE id=?',(rid,)).fetchone()
        if not row or row['state'] not in ('pending_approval','authorized'):raise Missing()
        t=json.loads(row['task'])
        if not approve:return session.finish(db,t,'revoked')
        if not allowed(t) or t['expires']<=time.time():return session.finish(db,t,'expired')
        db.execute("UPDATE req SET state='authorized',approval=? WHERE id=?",(wire(signed(key,t)).decode(),rid))
        return dict(id=rid,status='authorized')
