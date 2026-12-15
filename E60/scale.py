"""Storage-only scale sweep on generated records. No Parquet input or devices."""
import json, tempfile, os, shutil, subprocess, time, sys
from pathlib import Path
from core.base import store, REF, HOME, gate, unit, derive, AESGCM, sha

def build_writer(folder):
    folder.mkdir(exist_ok=True,parents=True)
    for name in ['Scale.cs','Scale.csproj','Observer.cs','store.py','PROTOCOL.md']:
        shutil.copyfile(REF/'dep'/name,folder/name)
    (folder/'NuGet.Config').write_text('<configuration><packageSources><clear/></packageSources></configuration>')
    subprocess.run(['dotnet','build','Scale.csproj','-c','Release','-o',str(folder/'.local/bin'),
                    '-p:UseAppHost=false','-p:UseSharedCompilation=false','-p:NuGetAudit=false','-v:q'],cwd=folder,check=True)
    store.ROOT=folder

def sweep(sizes, out):
    with tempfile.TemporaryDirectory() as temp:
        build_writer(Path(temp))
        rows=[]
        for n in sizes:
            print('Generated records:',n,flush=True)
            a,b=os.urandom(32),os.urandom(32)
            sid=os.urandom(16).hex()
            store.FULL=n
            with tempfile.TemporaryDirectory(dir=temp) as run:
                folder=Path(run)/'sealed'
                report,truth=store.build(folder,'generated',None,sid,[a,b])
                checks=0
                for customer,fields in truth.items():
                    for field,digest in fields.items():
                        label=unit(sid,customer,field)
                        key=derive(label,gate.prf(a,label),gate.prf(b,label))
                        data=store.slot(folder,int(customer),field)
                        plain=AESGCM(key).decrypt(data[:12],data[12:],label.encode())
                        if sha(store.value(plain))!=digest:
                            raise ValueError('control slot mismatch')
                        checks+=1
                rows.append(dict(records=n,checks=checks,**report))
                out.write_text(json.dumps(rows,indent=2))
if __name__=='__main__':
    dest=HOME/'results'/('scale-'+str(time.time_ns())+'.json')
    dest.parent.mkdir(exist_ok=True)
    sweep([512,10000,100000,1000000,6200000],dest)
