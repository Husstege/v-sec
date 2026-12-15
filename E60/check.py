"""E60 local acceptance tests. Runs only with synthetic ephemeral credentials."""
from pathlib import Path
import tempfile,time,json,subprocess,sys,os,concurrent.futures,contextlib,io
from core.base import HOME,inventory,public,sha,wire
from core.service import Session,init,operator,decide,Missing,today,values
from api import make,serve
from vsec import Client
from bench import external,local
def require(ok,name):
    if not ok: raise AssertionError(name)
    print('OK',name)
    checks.append(name)
def throws(kind,fn):
    try:fn()
    except kind:return True
    return False
def run(folder,report,full):
    require(inventory()==85,'A1 frozen E59')
    init(folder)
    s=Session(folder)
    key=operator(folder)
    def client(who='sales'):return Client(folder/'clients'/(who+'.json'),port)
    def ask(c,record='00000427'):return c.request('customer_contact',record,['naam','telefoon'])['id']
    def grant(c):
        rid=ask(c)
        decide(s,rid,True,key)
        return rid
    with serve(s) as port:
        c=client()
        other=client('finance')
        nobody=client()
        nobody.cfg['token']=''
        require(throws(RuntimeError,lambda:nobody.call('requests',{})),'B1 missing credentials')
        require(throws(RuntimeError,lambda:c.call('requests',dict(owner='finance',task='customer_finance',record='00000427',fields=['iban']))),'B2 D6 identity fixed')
        require(throws(RuntimeError,lambda:c.call('approve',{})),'B10 no approval endpoint')
        rid=ask(c)
        require(throws(RuntimeError,lambda:other.status(rid)),'B5 other client cannot access')
        require(c.receive(rid)['status']=='pending_approval' and s.read_count==0,'B3 pending')
        require(c.cancel(rid)['status']=='cancelled' and 'envelope' not in c.receive(rid),'B9 cancel')
        rid=grant(c)
        decide(s,rid,False,key)
        require(c.receive(rid)['status']=='revoked','manual revoke')
        rid=ask(c)
        with s.transaction() as db:
            row=db.execute('SELECT task FROM req WHERE id=?',(rid,)).fetchone()
            db.execute('UPDATE req SET task=? WHERE id=?',(wire(dict(json.loads(row[0]),expires=1)).decode(),rid))
        require(c.receive(rid)['status']=='expired','B6 expiry')
        mixed=c.request('customer_contact','00000427',['naam','iban'])
        require(mixed['status']=='denied' and s.read_count==0 and 'envelope' not in mixed,'B4 mixed')
        rid=grant(c)
        with s.transaction() as db:db.executemany('INSERT INTO used VALUES(?,?,?)',[(str(i),'sales',today()) for i in range(199)])
        result=c.receive(rid)
        require(result['data']=={k:values(427)[k] for k in ['naam','telefoon']} and c.receipt(rid)['bytes']==216,'A3 sales')
        require(c.call('receipts/verify',result['receipt'])['valid'],'C5 signed receipt')
        require(not c.call('receipts/verify',dict(result['receipt'],signature='00'*64))['valid'],'C5 invalid receipt refused')
        require(c.receive(rid)['status']=='already_used','B7 replay')
        require(c.receive(grant(c))['status']=='limit','B8 day limit')
        require(set(c.cfg)=={'owner','issuer','store','recipient','token','private'} and all(k not in json.dumps(result) for k in s.cfg['roots']),'C1 C2 no master keys')
        require(c.verify(result['receipt'])['delivery']==sha(result['envelope'].encode()),'C7 envelope digest')
        report.update(issuer=public(s.signer),receipt=result['receipt'],envelope=result['envelope'])
        import vsec
        want=dict(task='customer_contact',record='00000427',fields=['naam','telefoon'])
        require(throws(ValueError,lambda:vsec.unpack(result,dict(c.cfg,private=other.cfg['private']),rid,want)),'C3 recipient')
        from cryptography.exceptions import InvalidTag
        from core.base import gate,derive,unit,AESGCM,X25519PrivateKey
        payload=json.loads(result['envelope'])
        sk=X25519PrivateKey.from_private_bytes(bytes.fromhex(c.cfg['private']))
        fails=0
        for f,b in payload['blocks'].items():
            blob=bytes.fromhex(b)
            name=unit(c.cfg['store'],'00000427',f)
            for role in 'AB':
                share=gate.unwrap(sk,{k:bytes.fromhex(v) for k,v in payload['parts'][role][f].items()})
                if throws(InvalidTag,lambda:AESGCM(derive(name,share,bytes(32))).decrypt(blob[:12],blob[12:],name.encode())):fails+=1
        require(fails==4,'C4 single contribution rejected')
        for q in (c,other,nobody):q.close()
    s.close()
    s=Session(folder)
    with serve(s) as port:
        c=client()
        require(c.receive(rid)['status']=='already_used' and c.receipt(rid)['bytes']==216,'D2 restart')
        with s.transaction() as db:db.execute("DELETE FROM used WHERE id='0'")
        def collect(pair):
            q,x=pair
            try:return q.receive(x)['status']
            finally:q.close()
        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            statuses=list(pool.map(collect,[(q,grant(q)) for q in [client() for _ in range(4)]]))
        require(statuses.count('delivered')==1 and statuses.count('limit')==3,'D1 concurrent limit')
        f=client('finance')
        t=f.request('customer_finance','00000427',['openstaand_bedrag','iban'])['id']
        decide(s,t,True,key)
        r=f.receive(t)
        require(f.receipt(t)['bytes']==104 and r['data']=={k:values(427)[k] for k in ['openstaand_bedrag','iban']},'A4 A6 finance')
        c.close()
        f.close()
    s.close()
    auto=folder.parent/'auto'
    init(auto,True)
    s=Session(auto)
    with serve(s) as port:
        q=Client(auto/'clients/sales.json',port)
        rid=ask(q)
        with s.transaction() as db:
            db.execute("DELETE FROM blocks WHERE n=427 AND f='naam'")
        require(throws(RuntimeError,lambda:q.receive(rid)),'D4 missing block stops release')
        with s.transaction() as db:
            require(db.execute('SELECT count(*) FROM used').fetchone()[0]==0 and q.pending.get(rid) is not None,'D3 rollback')
        q.close()
    s.close()
    if full:
        group=folder.parent/'sdk'
        init(group,True)
        s=Session(group)
        with serve(s) as port:
            report['sdk']={}
            for name in ['python','dotnet','typescript']:
                result=(local if name=='python' else external)(s,port,name,2)
                report['sdk'][name]=result['deny']
            require(set(report['sdk'].values())=={'denied'},'A7 SDK convergence')
            examples(s,port)
        s.close()
def examples(s,port):
    for owner,args in [('assistant',[sys.executable,'-B','examples/assistant.py']),
      ('finance',['dotnet','examples/administration/bin/Release/net8.0/Demo.dll']),
      ('planner',['node','examples/planner.ts'])]:
        env=dict(os.environ,VSEC_PORT=str(port),VSEC_PROFILE=str(s.home/'clients'/(owner+'.json')))
        result=subprocess.check_output(args,cwd=HOME,env=env,timeout=60)
        require(b'denied' in result,'A8 example '+owner)
if __name__=='__main__':
    checks=[]
    report=dict(checks=checks,mode='software',full='--all' in sys.argv)
    path=HOME/'results'/('checks-'+str(time.time_ns())+'.json')
    path.parent.mkdir(exist_ok=True)
    try:
        with tempfile.TemporaryDirectory() as tmp:run(Path(tmp)/'manual',report,report['full'])
        report['passed']=True
    except BaseException as e:
        report.update(passed=False,error=type(e).__name__)
        raise
    finally:path.write_text(json.dumps(report,indent=2))
