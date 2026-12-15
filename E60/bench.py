"""Round trip measurements, receipt and field verification included on every path."""
import os,sys,json,subprocess,tempfile,time,math,statistics
from pathlib import Path
from core.service import Session,init
from core.base import HOME
from api import serve
from vsec import Client,unpack
TASK=dict(task='customer_contact',record='00000427',fields=['naam','telefoon'])
def local(s,port,name,n):
    c=Client(s.home/'clients/sales.json',port)
    owner=s.auth(c.cfg['token'])
    def run(p):
        if name=='python':return c.wait_and_receive(c.request(**p))
        if name=='direct':r=s.request(owner,p)
        else:r=c.call('requests',p)
        if r['status']!='authorized':return r
        rid=r['id']
        r=s.action(owner,rid,'receive') if name=='direct' else c.call('requests/'+rid+'/receive',{})
        r['data']=unpack(r,c.cfg,rid,p)
        return r
    rows=[]
    for i in range(-1,n):
        start=time.perf_counter_ns()
        x=run(TASK)
        ms=(time.perf_counter_ns()-start)/1e6
        if x['data']!={'naam':'Test Customer 00000427','telefoon':'NO-CALL-00000427'}:raise ValueError('wrong data')
        if i>=0:rows.append(ms)
    bad=run(dict(TASK,fields=['naam','iban']))
    if bad['status']!='denied' or c.verify(bad['receipt'])['bytes']!=0:raise ValueError('mixed')
    c.close()
    return dict(ms=rows,deny='denied',read=216)
def external(s,port,name,n):
    cmd=['node','tests/bench.mjs'] if name=='typescript' else ['dotnet','tests/dotnet/bin/Release/net8.0/Bench.dll']
    env=dict(os.environ,VSEC_PORT=str(port),VSEC_PROFILE=str(s.home/'clients/sales.json'))
    return json.loads(subprocess.check_output([*cmd,str(n)],cwd=HOME,env=env,timeout=max(40,n*.2)))
def stats(values):
    rows=sorted(values)
    return dict(n=len(rows),median_ms=statistics.median(rows),p95_ms=rows[math.ceil(.95*len(rows))-1],
                p99_ms=rows[math.ceil(.99*len(rows))-1],tasks_s=len(rows)*1000/sum(rows))
def bench(n=1000,series=5):
    dest=HOME/'results'/('bench-'+str(time.time_ns())+'.json')
    dest.parent.mkdir(exist_ok=True)
    names=['direct','http','python','dotnet','typescript']
    report=dict(mode='software-only',series=[],count=n,clock='perf_counter / Stopwatch / performance.now',dataset=512)
    with tempfile.TemporaryDirectory() as tmp:
        folder=Path(tmp)/'lab'
        init(folder,True,cap=n+1)
        s=Session(folder)
        with serve(s) as port:
            for j in range(series):
                for name in names[j:]+names[:j]:
                    with s.transaction() as db:
                        db.execute('DELETE FROM used')
                        db.execute('DELETE FROM req')
                    cpu=time.process_time()
                    result=(external if name in ['typescript','dotnet'] else local)(s,port,name,n)
                    metrics=stats(result['ms'])
                    print(j+1,name,metrics,flush=True)
                    with s.transaction() as db:
                        if db.execute('select count(*) from used').fetchone()[0]!=n+1:raise ValueError('count')
                    report['series'].append(dict(series=j+1,client=name,process_cpu_s=time.process_time()-cpu,**metrics,**result))
                    dest.write_text(json.dumps(report))
        s.close()
    report['summary']={name:stats([x for row in report['series'] if row['client']==name for x in row['ms']]) for name in names}
    dest.write_text(json.dumps(report))
    return report['summary']
if __name__=='__main__':print(bench())
