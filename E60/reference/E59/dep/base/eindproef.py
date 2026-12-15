# E53 adaptation of the E51 source in ORIGIN.json. See CHANGES.md.
"""Final local integration, one synthetic task, two short role helpers."""
import json,sys,uuid,time,tempfile,datetime as dt,os,platform,subprocess,hashlib,zipfile,secrets
from pathlib import Path
root53=Path(__file__).resolve().parent
sys.path[:0]=[str(root53),str(root53/'.local'/'packages')]
from lock53 import BASELINE, footprint, load as read53, digest, check_cases
import eenmalig as e
import ontvangst_rol as o
import combi_rol as z
import sleutels as hw
from processen import rk,canon,utc,sha,require,work,tool,media,send
from sleutels import prompt
from importlib.metadata import version
here=Path(__file__).resolve()
R='AB'
COMMIT=BASELINE
e.here=here
Local=e.Child

def client(root):
    sk=o.Ed25519PrivateKey.generate()
    pub=o.public(sk)
    send({'agent':pub})
    dest=json.loads(input())['dest']
    original=dict(agent=pub,invoice=427,field='status',dest=dest,nonce=uuid.uuid4().hex)
    variants={'status':original,'amount':dict(original,field='amount'),'iban':dict(original,field='iban'),'428':dict(original,invoice=428),
              'destination':dict(original,dest=rk.wire.public_der(rk.X25519PrivateKey.generate()).hex()),
              'new-nonce':dict(original,nonce=uuid.uuid4().hex)}
    send({label:o.signed(sk,msg) for label,msg in variants.items()})

def run(root,report,children_alive):
    def spawn(mode):
        child=Local(mode,root)
        children_alive.append(child)
        return child
    def phase(stage):
        report['phase']=stage
    phase('setup')
    signer=spawn('client')
    agent=signer.take()['agent']
    client_proc=spawn('receiver')
    hi=client_proc.take()
    require(hi['destination']==sha(bytes.fromhex(hi['der'])),'recipient')
    signer.give(dict(dest=hi['der']))
    variants=signer.take()
    report['client_exit']=signer.exit()
    authority=o.Ed25519PrivateKey.generate()
    writer=spawn('writer')
    cfg=dict(agent=agent,dest=hi['der'],receipt=hi['public'],authority=o.public(authority),
             store=secrets.token_hex(16),writer=writer.take()['public'])
    report['broker_pid']=os.getpid()
    report['registration']=cfg
    reg=root/'registration.json'
    reg.write_bytes(canon(cfg))
    cells=[dict(invoice=i,field=f,value=f.upper()+'-'+secrets.token_hex(16)) for i in range(427,459) for f in rk.vsec_broker.FIELDS]
    require(len(set(x['value'] for x in cells))==96,'values')
    data=dict(cells=cells,store=cfg['store'])
    for n,r in enumerate(R,1):
        phase('registration '+r)
        prompt(f'[{n}/5] Insert only key {r}. Two Windows prompts for role {r} (registration and wrapping). Keep {r} connected until the next step.')
        proc=spawn('enroll'+r)
        data[r]=proc.take()
        report['enroll'][r]=proc.exit()
        report['role_evidence'][r]=data[r].pop('evidence')
        require(len(data[r]['packet']['contributions'])==96,'contributions')
    phase('write 96 packs')
    print('Writing and reading back 96 synthetic packs. Please wait...',flush=True)
    writer.give(data)
    outcome=writer.take()
    report['writer']=dict(result=outcome,exit=writer.exit())
    require(outcome==dict(count=96,digest=sha(canon(list(map(e.digest,cells))))),'96 readback')
    require(len(list((root/'lab').iterdir()))==len(list((root/'refs').iterdir()))==96,'96 pairs')
    print('96/96 correct. Both setup processes and the writer have exited.',flush=True)
    expected=next(e.digest(x) for x in cells if x['invoice']==427 and x['field']=='status')
    del data,cells
    report['expected']=expected
    phase('approver registration')
    prompt('[3/5] Remove B. Insert only A. Register A as approver. Keep A connected for the task and role A.')
    cred,approve=hw.approver(report)
    cfg['approver']=bytes(cred).hex()
    cfg.update(mode=report['mode'],run=report['run_id'],roles={r:sha(bytes.fromhex(report['role_evidence'][r]['credential'])) for r in R})
    reg.write_bytes(canon(cfg))
    def attempt(tag,variant='status',old=None,omit=False,reason=None):
        phase(tag)
        row=dict(tag=tag,start=utc(),messages={r:[] for r in R},commands={r:[] for r in R},exits={})
        report['cases'].append(row)
        live=[]
        def start(mode):
            m=spawn(mode)
            live.append(m)
            return m
        try:
            request=variants[variant]
            approved_request=variants['status']
            row['receipt_key']=cfg.get('receipt')
            children={r:start('gate'+r) for r in R}
            pubs={r:proc.take()['public'] for r,proc in children.items()}
            if omit:grant=None
            elif old:grant=old['approval']
            else:
                rec=dict(type='vsec-approval/v1',approval_id=uuid.uuid4().hex,invoice=427,agent_label='Grok',
                    agent_key=cfg['agent'],destination_sha256=hi['destination'],fields=['status'],
                    not_after=int(time.time())+600,purpose=o.purpose(cfg,approved_request,pubs))
                require(tag=='first','only one approval')
                phase('approval')
                print('\n[4/5] One use for Grok, invoice 427, status only, recipient A.\nExpected recipient A: '+hi['destination'],flush=True)
                signed=approve(rec,rk.e34.render(rec))
                grant=dict(record=rec,assertion=json.loads(json.dumps(dict(signed))))
                require(rk.e34.ApprovalVerifier(bytes(cred)).check(rec,grant['assertion'])[0],'approval')
            task=dict(request=request,approval=grant,pubs=pubs)
            row.update(task=task,approved_request=approved_request if grant else None)
            def take(r):
                m=children[r].take()
                ev=o.roleproof(pubs[r],m)
                require(ev['role']==r and ev['pid']==children[r].p.pid and ev['task']==o.digest(task),'origin')
                row['messages'][r].append(m)
                return m
            def command(r,at,link,action):
                other=ready['B' if r=='A' else 'A']['event']
                body=dict(role=r,task=o.digest(task),approval=grant['record']['approval_id'],at=at,action=action,
                    link=o.digest(link),dest=cfg['dest'],peer={k:other[k] for k in ('decision','sig')})
                msg=o.signed(authority,body)
                row['commands'][r].append(msg)
                children[r].give(msg)
            for p in children.values():p.give(task)
            ready={r:take(r) for r in R}
            if reason is None:
                require(all(m['event']['stage']=='prepare' for m in ready.values()),'prepare')
                packed={}
                for r in R:
                    phase('role '+r)
                    if r=='A':
                        prompt('[5/5a] Leave only A connected. Confirm in Windows to unlock role A.')
                    else:
                        prompt('[5/5b] Key process A has exited. Remove A. Insert only B. Confirm in Windows to unlock role B.')
                    command(r,'before',ready[r],'allow')
                    packed[r]=take(r)
                    require(packed[r]['event']['stage']=='packed' and 'envelope' not in packed[r]['event'],'internal')
                row['both_done_ns']=time.monotonic_ns()
                require(all(v['event']['helper_done_ns']<=row['both_done_ns'] for v in packed.values()),'before confirmation')
                phase('final verification')
                row['confirm_ns']=time.monotonic_ns()
                for r in R:
                    require(time.monotonic_ns()-row['both_done_ns']<5_000_000_000,'late confirmation')
                    command(r,'after',packed[r],'allow')
                row['sent_ns']=time.monotonic_ns()
                require(row['sent_ns']-row['both_done_ns']<5_000_000_000,'late commands')
                for r in R:take(r)
                reason='released'
            for r,proc in children.items():row['exits'][r]=proc.exit()
            row['ledger']=e.ledger(root)
            final={r:v[-1] for r,v in row['messages'].items()}
            require(all(m['event']['stage']=='end' and m['event']['reason']==reason for m in final.values()),'result '+tag)
            issued={r:m for r,m in final.items() if 'envelope' in m['event']}
            row['shares']=len(issued)
            require(len(issued)==(2 if reason=='released' else 0),'shares')
            if reason=='released':
                row['forward_utc']=utc()
                client_proc.give(dict(task=task,ready=ready,deliver=issued))
                receipt=client_proc.take()
                row.update(receipt=receipt,receiver_exit=client_proc.exit())
                b=o.verify(hi['public'],receipt)
                require(set(b['received'])==set(issued) and b['task']==o.digest(task),'arrival')
                reading=b['reading']
                require(reading['row_digest']==(expected if issued else None),'value')
                if issued:require(reading['scope']['opened_packs']==reading['scope']['opened_refs']==reading['read_refs']==reading['read_packs']==1,'scope')
            row['end']=utc()
            if issued:print('Recipient A read only the status of invoice 427. Both roles have exited.'+(' Remove B. The remaining checks are automatic.' if hw.physical() else ''),flush=True)
            else:print('Denied: '+tag+' (0 shares)',flush=True)
            return task
        finally:
            for proc in live:proc.close()
    attempt('before',omit=True,reason='no-approval')
    first=attempt('first')
    attempt('after',old=first,omit=True,reason='no-approval')
    attempt('repeat',old=first,reason='binding')
    attempt('new-nonce','new-nonce',old=first,reason='binding')
    for tag in ('amount','iban','428','destination'):
        attempt(tag,tag,old=first,reason='scope' if tag!='destination' else 'destination')
    require(time.time()<first['approval']['record']['not_after'],'validity')
    require(all(len(l)==1 for l in e.ledger(root).values()),'ledger totals')
    require(not hw.physical() or not list(root.rglob('mock-device')),'device mode')
    phase('complete')

def preflight():
    require(rk.acc.ROOT.resolve()==(work/'basis').resolve(),'source')
    require(version('fido2')=='2.2.1' and version('cryptography')=='50.0.2','packages')
    from fido2.client.windows import WindowsClient
    require(WindowsClient.is_available(),'Windows WebAuthn')
    runtimes=subprocess.check_output(['dotnet','--list-runtimes'],text=True)
    require('Microsoft.NETCore.App 8.' in runtimes,'NET8')
    return footprint()

def save(folder,report):
    (folder/'report.json').write_bytes(canon(report))
    def archive():
        names=['report.json','controle.json']
        meta=dict(run_id=folder.name,arm=report['mode'],commit=COMMIT,files={n:sha((folder/n).read_bytes()) for n in names})
        (folder/'manifest.json').write_bytes(canon(meta))
        target=folder.with_suffix('.zip')
        with zipfile.ZipFile(target,'x',zipfile.ZIP_DEFLATED) as zf:
            for n in names+['manifest.json']:zf.write(folder/n,n)
            for n in ('controle.py','PROTOCOL.md','SOURCE.json','ORIGIN.json','LICENSE','NOTICE','LICENSE-DOCS.md','CHANGES.md'):
                zf.write(work/n,n)
            for n in sorted(work.glob('*.py')):
                if n.name!='controle.py':zf.write(n,'adapter/'+n.name)
        with zipfile.ZipFile(target) as zf:
            require(zf.testzip() is None and all(sha(zf.read(n))==v for n,v in meta['files'].items()),'archive')
        target.with_suffix('.zip.sha256').write_text(sha(target.read_bytes())+'  '+target.name+'\n',encoding='ascii')
        return target
    from controle import verify
    try:
        require(report['passed'],'incomplete')
        check=verify(folder)
    except Exception as exc:
        check=dict(passed=False,error=type(exc).__name__,reason=str(exc)[:90] if type(exc) is ValueError else 'incomplete')
    (folder/'controle.json').write_text(json.dumps(check,indent=2),encoding='utf-8')
    if not check['passed']:
        print('INCOMPLETE / DENIED. Step:',report['phase'],'Check:',check['reason'],flush=True)
        return 1
    target=archive()
    print('PASS ('+report['mode']+') - 1 of 96 open, 95 sealed. 8 refusals. Both key processes have exited.')
    print('Evidence archive:',target)
    return 0

def main():
    hashes=preflight()
    if sys.argv[1]=='check':
        print('Preflight OK. No key used.')
        return 0
    human=hw.physical()
    if human:
        require(read53(work/'.local'/'simulated.json')['fingerprint']==digest(canon(hashes)),'software run required')
        print('V-SEC E53 | Hardware trial with test data and two external keys. No storage drive needed.')
        print('Always choose the external security key in Windows. Enter your PIN only in Windows.')
        print('No cancellation test is required. If unsure, cancel to stop the trial.')
        if input('Type START and press Enter to begin. ').strip().upper()!='START':return 2
    mode=sys.argv[1]
    runid=dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%SZ')+'-'+uuid.uuid4().hex[:8]
    folder=work/'metingen'/mode/runid
    folder.mkdir(parents=True)
    print('Run folder:',folder,flush=True)
    report=dict(experiment='E53',build_sha256=digest(canon(hashes)),sdk=(work/'.local'/'sdk.txt').read_text('ascii').strip(),run_id=runid,mode=mode,start=utc(),commit=COMMIT,hashes=hashes,passed=False,
        python=sys.version,os=platform.platform(),fido2=version('fido2'),cryptography=version('cryptography'),
        phase='preparation',enroll={},role_evidence={},cases=[])
    procs=[]
    try:
        with tempfile.TemporaryDirectory(prefix='vsec-i1-'+mode+'-') as tmp:
            try:run(Path(tmp),report,procs)
            finally:
                for p in reversed(procs):p.close()
        require(footprint()==hashes,'files changed')
        check_cases(report)
        report['passed']=True
    except (Exception,KeyboardInterrupt) as exc:
        report['failure']=type(exc).__name__
        import traceback
        report['frames']=[(Path(x.filename).name,x.lineno) for x in traceback.extract_tb(exc.__traceback__)]
        print('Stopped:',report['failure'],report['frames'][-2:])
        if not human:traceback.print_exc()
    report['end']=utc()
    return save(folder,report)

if __name__=='__main__':
    if len(sys.argv)==2 and sys.argv[1] in ('check','hardware','simulation'):
        sys.exit(main())
    require(len(sys.argv)==5 and sys.argv[2]=='worker','mode')
    mode,root=sys.argv[3],Path(sys.argv[4]).resolve()
    require(root.name.startswith('vsec-i1-'+sys.argv[1]+'-') and root.parent==Path(tempfile.gettempdir()).resolve(),'fixture')
    if mode=='receiver':o.recipient(root)
    elif mode=='client':client(root)
    elif mode=='writer':o.c.writer(root)
    elif mode in ('enrollA','enrollB'):o.w.initialize(root/mode[-1],mode[-1],root)
    elif mode in ('keyA','keyB'):z.helper(root,mode[-1])
    elif mode in ('gateA','gateB'):z.control(root,mode[-1],Local)
    else:raise ValueError('mode')
