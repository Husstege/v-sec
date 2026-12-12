"""Final local integration, one synthetic task, two short role helpers."""
import json,sys,uuid,time,tempfile,datetime as dt,os,platform,subprocess,hashlib,zipfile,secrets
from pathlib import Path
if sys.flags.no_site:
    sys.path.insert(0,r'C:\VSEC-test\venv\Lib\site-packages')
import eenmalig as e
import ontvangst_rol as o
import combi_rol as z
import sleutels as hw
from processen import rk,canon,utc,sha,require,work,tool,media,send
from sleutels import prompt
from importlib.metadata import version
here=Path(__file__).resolve()
R='AB'
COMMIT='d976a9660a28a3882519207e187001c425700750'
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
        phase('registratie '+r)
        prompt(f'[{n}/5] Alleen sleutel {r} erin. Twee Windows-vragen voor rol {r} (registreren en verpakken). Laat {r} zitten tot de volgende stap.')
        proc=spawn('enroll'+r)
        data[r]=proc.take()
        report['enroll'][r]=proc.exit()
        report['role_evidence'][r]=data[r].pop('evidence')
        require(len(data[r]['packet']['contributions'])==96,'contributions')
    phase('96 packs schrijven')
    print('96 synthetische packs schrijven en teruglezen. Wacht even...',flush=True)
    writer.give(data)
    outcome=writer.take()
    report['writer']=dict(result=outcome,exit=writer.exit())
    require(outcome==dict(count=96,digest=sha(canon(list(map(e.digest,cells))))),'96 readback')
    require(len(list((root/'lab').iterdir()))==len(list((root/'refs').iterdir()))==96,'96 pairs')
    print('96/96 correct. Beide inrichtprocessen en de schrijver zijn gestopt.',flush=True)
    expected=next(e.digest(x) for x in cells if x['invoice']==427 and x['field']=='status')
    del data,cells
    report['expected']=expected
    phase('registratie goedkeurder')
    prompt('[3/5] Haal B eruit. Alleen A erin. Registreer A als goedkeurder. Laat A zitten voor de taak en rol A.')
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
                phase('goedkeuring')
                print('\n[4/5] Eenmalig Grok, factuur 427, alleen status, ontvanger A.\nVerwachte ontvanger A: '+hi['destination'],flush=True)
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
                    phase('rol '+r)
                    if r=='A':
                        prompt('[5/5a] Laat alleen A zitten. Open rol A met een Windows-bevestiging.')
                    else:
                        prompt('[5/5b] Sleutelproces A is gestopt. Haal A eruit. Alleen B erin. Open rol B met een Windows-bevestiging.')
                    command(r,'before',ready[r],'allow')
                    packed[r]=take(r)
                    require(packed[r]['event']['stage']=='packed' and 'envelope' not in packed[r]['event'],'internal')
                row['both_done_ns']=time.monotonic_ns()
                require(all(v['event']['helper_done_ns']<=row['both_done_ns'] for v in packed.values()),'before confirmation')
                phase('slotcontrole')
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
            if issued:print('Ontvanger A las alleen de status van 427. Beide rollen gestopt.'+(' Haal B eruit. De rest gaat automatisch.' if hw.physical() else ''),flush=True)
            else:print('Geweigerd: '+tag+' (0 aandelen)',flush=True)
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

def footprint():
    files=list(work.glob('*.py'))+[work/'PROTOCOL.md',work/'basis.zip']+list((work/'basis').rglob('*.py'))+list((work/'build').rglob('*.json'))+list((work/'build').rglob('*.dll'))
    hashes={p.relative_to(work).as_posix():sha(p.read_bytes()) for p in files}
    require(hashes['PROTOCOL.md']=='fb18236bae0e006b234c9cade8781d5260a2abf4800b00d1bf147661e21c8b39','protocol')
    require(hashes['build/tool/bin/Tool.dll']=='d415a2df8b1e88473ba663abce8f23d56a9b10a842b8316aef1c36ce3f97f7fc','reader')
    require(hashes['build/media/bin/Vsec.MediaChunkPack.dll']=='81cd6e28013152d5eaa3bb7ba0cee35b1fd48faa70b8593d7e92767f4c9d7ee9','writer')
    with zipfile.ZipFile(work/'basis.zip') as f:
        require(f.comment.decode()==COMMIT,'base')
        for n in f.namelist():
            if n.endswith('.py'):require(sha(f.read(n))==hashes['basis/'+n],'source '+n)
    return hashes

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
            for n in ('controle.py','PROTOCOL.md'):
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
        print('ONVOLLEDIG / GEWEIGERD. Stap:',report['phase'],'Controle:',check['reason'],flush=True)
        return 1
    target=archive()
    print('PASS ('+report['mode']+') - 1 van 96, 95 dicht. 8 weigeringen. Beide sleutelprocessen gestopt.')
    print('Controlepakket:',target)
    return 0

def main():
    hashes=preflight()
    if sys.argv[1]=='check':
        print('Voorcontrole OK. Geen sleutel gebruikt.')
        return 0
    human=hw.physical()
    if human:
        require(json.loads((work/'vastgelegd.json').read_bytes())==hashes,'adapter gewijzigd')
        print('V-SEC | Fysieke eindproef, testgegevens, beide externe sleutels. Geen opslagstick nodig.')
        print('Kies in Windows steeds de externe beveiligingssleutel. PIN uitsluitend in Windows.')
        print('Geen dialoog bewust annuleren. Kies bij twijfel wel Annuleren. Dit breekt de proef af.')
        if input('Typ START en druk op Enter om te beginnen. ').strip().upper()!='START':return 2
    mode=sys.argv[1]
    runid=dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%SZ')+'-'+uuid.uuid4().hex[:8]
    folder=work/'metingen'/mode/runid
    folder.mkdir(parents=True)
    print('Meting:',folder,flush=True)
    report=dict(run_id=runid,mode=mode,start=utc(),commit=COMMIT,hashes=hashes,passed=False,
        python=sys.version,os=platform.platform(),fido2=version('fido2'),cryptography=version('cryptography'),
        phase='preparation',enroll={},role_evidence={},cases=[])
    procs=[]
    try:
        with tempfile.TemporaryDirectory(prefix='vsec-i1-'+mode+'-') as tmp:
            try:run(Path(tmp),report,procs)
            finally:
                for p in reversed(procs):p.close()
        require(footprint()==hashes,'files changed')
        report['passed']=True
    except (Exception,KeyboardInterrupt) as exc:
        report['failure']=type(exc).__name__
        import traceback
        report['frames']=[(Path(x.filename).name,x.lineno) for x in traceback.extract_tb(exc.__traceback__)]
        print('Afgebroken:',report['failure'],report['frames'][-2:])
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
