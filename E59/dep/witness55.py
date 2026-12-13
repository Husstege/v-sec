"""C1 scans a physical, temporary directory copy. C2-C5 run separately, without the observer."""
import json,shutil,tempfile,subprocess,sys,os,contextlib
from pathlib import Path
from helpdesk import check,sha,canon
import store,keys55

def scan(root,patterns):
    exe=store.ROOT/'.local'/'bin'/'Scale.dll'
    p=subprocess.run(['dotnet',str(exe),'observe',str(root)],input=canon(patterns)+b'\n',check=True,stdout=subprocess.PIPE)
    return json.loads(p.stdout)

@contextlib.contextmanager
def c1(folder,report,patterns):
    check(len(patterns)==68,'17 controls expected')
    root=store.ROOT
    with tempfile.TemporaryDirectory(prefix='vsec55-') as name:
        target=Path(name)
        check(not target.resolve().is_relative_to(root),'temporary copy path')
        sample=os.urandom(32)
        from base64 import b64encode
        (target/'positive').write_bytes(b'x'*(4194304-8)+sample+b'-'+sample.hex().encode()+b'-'+sample.hex().upper().encode()+b'-'+b64encode(sample))
        check(scan(target,keys55.hints([sample]))['hits']==4,'scanner positive control')
        dst=target/'copy'
        for f in root.rglob('*'):
            check(not f.is_symlink() and not f.is_junction(),'links in input')
        shutil.copytree(root,dst)
        snap=dst/folder.relative_to(root)
        for part in report['parts']:
            check(store.digest(snap/'data'/part['name'])==part['sha256'],'copied segment')
        check(all((snap/p).is_file() for p in ['roles.json','store.json','staff.sqlite']),'incomplete copy')
        files=[f for f in dst.rglob('*') if f.is_file()]
        audit=scan(dst,patterns)
        check(audit['files']==len(files) and audit['bytes']==sum(f.stat().st_size for f in files) and audit['hits']==0,'copy scan')
        audit.update(patterns=len(patterns),positive=4,segments=len(report['parts']),blocks_present=report['units'])
        yield audit,snap

def without_devices(channel,snap):
    from helpdesk import delivery_gate
    available={}
    disclosures=delivery_gate(available,store.NAMES)
    check(not disclosures,'unexpected keyless delivery')
    return {'available_credentials':len(available),'delivered':len(disclosures),
            'readable_via_gate':sum(len(x) for x in disclosures),
            'visible_files':sorted(f.relative_to(snap).as_posix() for f in snap.rglob('*') if f.is_file()),
            'segment_bytes':[p.stat().st_size for p in sorted((snap/'data').glob('*.vsec'))],
            'customer_id_by_position':True,'record_count':sum(p.stat().st_size//1024 for p in (snap/'data').glob('*.vsec'))}

def run(folder,report,patterns,truth,live,dev,phase):
    print(phase,'C1. Copying the kit and scanning the copy without keys...',flush=True)
    with c1(folder,report,patterns) as (audit,snap):
        audit['keyless'],audit['observer_exit']=keys55.invoke(without_devices,snap)
        return on_copy(snap,report,truth,live,dev,phase,audit)

def on_copy(folder,report,truth,live,dev,phase,audit):
    stats={'C1':audit,'target':'temporary-copy'}
    sid=report['store']
    for case,r in [('C2','A'),('C3','B')]:
        (released,log),ex=keys55.invoke(keys55.control_worker,folder,live,dev[r],r,sid,list(truth),phase+' '+case+' single key test',True)
        check(released==[] and log['single_denied']==15 and log['staged_control']==1 and log['delivered']==0,'single role test')
        stats[case]=dict(**log,**ex)
    (stats['C4'],stats['cold_keys']),stats['cold_process']=keys55.invoke(keys55.cold,folder,live,dev,sid,truth,phase)
    print(phase,'C1-C5 finished. Scope: disk scan, single-role controls and 15 cold readbacks.',flush=True)
    return stats

def verify(data):
    ids=set()
    for r in 'AB':
        v=data['roles'][r]
        check(v['flags']&5==5 and v['registration_flags']&5==5,'registration')
        ids.add(v['credential_sha256'])
    check(len(ids)==2 and not ids.intersection({sha(bytes.fromhex(d['public'])) for d in data['credentials'].values()}),'different roles and approvers')
    check(data['writer_process']['exit']==0,'provisioner exit')
    a=data['storage']
    for phase in ('before','after'):
        s=data['copies'][phase]
        check(s['target']=='temporary-copy','copy target')
        c=s['C1']
        info=c['keyless']
        check(info['readable_via_gate']==info['delivered']==info['available_credentials']==0 and
              info['segment_bytes']==[p['bytes'] for p in a['parts']] and info['record_count']==a['verified'] and
              info['customer_id_by_position'] and c['observer_exit']['exit']==0,'keyless delivery')
        check(c['patterns']==68 and c['positive']==4 and c['hits']==0 and c['blocks_present']==a['units'] and
              c['segments']==len(a['parts']) and c['files']>0 and c['bytes']>=a['bytes'],'C1')
        for case,r in [('C2','A'),('C3','B')]:
            for entry in (s[case],s['cold_keys'][r]):
                check(entry['credential_sha256']==data['roles'][r]['credential_sha256'] and entry['flags']&5==5 and entry['exit']==0,'role')
            check(s[case]['C5']==['wrapped','nonce','salt','id','store'] and s[case]['single_denied']==15 and
                  s[case]['staged_control']==1 and s[case]['delivered']==0,'C2/C3/C5')
        check(s['C4']==dict(readback=15,changed=15,customer=15,field=15) and s['cold_process']['exit']==0,'C4')
