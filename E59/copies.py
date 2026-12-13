"""Separate inspection of a byte copy. Never execute the copied program."""
import os, sys, json, shutil, tempfile
from pathlib import Path
from sealed import k, need, ROOT, store, digest, gate, unit, derive, canon, AESGCM, InvalidTag
from helpdesk import delivery_gate, der, X25519PrivateKey
from witness55 import scan

def inventory(root):
    result={}
    for p in root.rglob('*'):
        need(not p.is_symlink() and not p.is_junction(),"linked path in kit")
        if p.is_file():result[p.relative_to(root).as_posix()]=p.stat().st_size
    return result

def start_gate(available,fields):
    # No partial bundle can pass the same two-role field gate.
    return delivery_gate(available,fields)

def observer(pipe,root,relative,patterns):
    files=inventory(root)
    report=scan(root,patterns)
    record=sum((root/relative/'data'/('segment-%02d.vsec'%i)).stat().st_size for i in
               range(1,len(list((root/relative/'data').glob('*.vsec')))+1))//1024
    need(sum(files.values())==report['bytes'] and len(files)==report['files'] and report['hits']==0,'C1 scan')
    return dict(**report,inventory=files,patterns=len(patterns),record_count=record,position_reveals_id=True,
                delivered=len(start_gate({},store.NAMES)))

def single(pipe,folder,r,ids,device,phase):
    live=sys.argv[1]=='hardware'
    sid=json.loads((folder/'store.json').read_bytes())['store']
    root,log=k.open_one(pipe,folder,live,device,r,sid,phase,True)
    pk=der(X25519PrivateKey.generate())
    denied=0
    for i in ids:
        for f in store.NAMES:
            u=unit(sid,i,f)
            one=gate.prf(root,u)
            staged={r:{f:gate.wrap(pk,one,canon([r,i,f]))}}
            need(not start_gate(staged,[f]),'one-sided release')
            block=store.slot(folder,int(i),f)
            try:AESGCM(derive(u,one,bytes(32))).decrypt(block[:12],block[12:],u.encode())
            except InvalidTag:denied+=1
            else:raise RuntimeError('one-role opening')
    return dict(**log,refused=denied,delivered=0,started=[r])

def restart(pipe,folder,control,*mock):
    live=sys.argv[1]=='hardware'
    need(len(mock)==int(not live),'device mismatch')
    dev=k.devices(True) if live else mock[0]
    sid=json.loads((folder/'store.json').read_bytes())['store']
    truth=json.loads(control.read_bytes())
    return k.cold(pipe,folder,live,dev,sid,truth,'Cold restart')

def inspect_copy(home,storage,truth,patterns,devices,phase):
    print(phase,'C1. Copying all kit files and scanning in a separate process. Please wait.',flush=True)
    rel=home.relative_to(ROOT)/'sealed'
    need(len(patterns)==68,'observer controls')
    files=inventory(ROOT)
    with tempfile.TemporaryDirectory(prefix='vsec59-') as tmp:
        tmp=Path(tmp)
        need(not tmp.resolve().is_relative_to(ROOT),'temporary directory')
        sample=os.urandom(32)
        from base64 import b64encode
        (tmp/'positive').write_bytes(b'x'*(4194304-8)+sample+b'-'+sample.hex().encode()+b'-'+sample.hex().upper().encode()+b'-'+b64encode(sample))
        positive=scan(tmp,k.hints([sample]))['hits']
        need(positive==4,'observer sensitivity')
        target=tmp/'snapshot'
        shutil.copytree(ROOT,target)
        folder=target/rel
        for p in storage['parts']:
            need(digest(folder/'data'/p['name'])==p['sha256'],'copied segment')
        report,event=k.invoke(observer,target,rel,patterns)
        need(files==report['inventory'] and report['record_count']==storage['verified'] and report['delivered']==0,'C1 copy')
        out={'C1':dict(**report,positive=positive,worker=event)}
        for test,r in [('C2','A'),('C3','B')]:
            log,exitinfo=k.invoke(single,folder,r,list(truth),devices[r],phase+' '+test+' single-key control')
            need(log['refused']==15 and len(log['C5'])==5,'single-key controls')
            out[test]=dict(**log,**exitinfo)
        # Truth contains only hashes, stays in the temporary folder and is never published.
        ctrl=tmp/'controls.json'
        ctrl.write_bytes(canon(truth))
        args=[] if sys.argv[1]=='hardware' else [devices]
        (counts,keys),worker=k.invoke(restart,folder,ctrl,*args)
        need(counts['readback']==15,'C4 cold restart')
        out['C4']=dict(counts=counts,keys=keys,worker=worker,paths_only=not args)
        print(phase,'C1-C5 verified. No observer hits. Cold restart 15/15.',flush=True)
        return out

def clean(payload,patterns):
    with tempfile.TemporaryDirectory(prefix='proof-check-') as scratch:
        path=Path(scratch)
        (path/'measurement.json').write_bytes(payload)
        need(scan(path,patterns)['hits']==0,'secret in report')
    lower=payload.lower()
    need(not any(v in lower for v in (b'users\\\\',b'/home/',b'-----begin',b'prf_output',b'password',b'"pin":')),'private metadata')
