"""E55 Finance/Sales. Local, fresh credentials, no PIN input in the console."""
import sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path[:0]=[str(HERE),str(HERE/'.local'/'packages')]
import store as sealed
import keys55,witness55,receipt55
LABELS={'naam':'name','telefoon':'phone','openstaand_bedrag':'outstanding balance','iban':'IBAN'}
def labels(fields):
    return ', '.join(LABELS[f] for f in fields)
def job(who):
    return 'Finance' if who=='A' else 'Sales'
from helpdesk import (hw,e34,sha,canon,Lab,check,assign,issue,day,token,der,count,tx,
                     X25519PrivateKey, ROOT, KIT_HASH, DOMAIN, AuthenticationResponse)

from dataclasses import replace
from pathlib import Path
import tempfile,sys,time,datetime as dt,json,zipfile,uuid,platform,os

USERS={'A':'Financien','B':'Sales'}
TASKS={'A':[['openstaand_bedrag','naam','telefoon'],['openstaand_bedrag','iban'],['openstaand_bedrag']],
       'B':[['naam','openstaand_bedrag','iban'],['naam','telefoon'],['naam']]}
CUSTOMER='00000427'
def now():return int(time.time())
def sendmsg(msg):print(msg,flush=True)
def ready(live,msg):
    sendmsg('\n'+(msg if live else 'Simulation '+msg[:5]))
    if live:input('Press Enter when ready. ')

class Staff:
    def __init__(self,who,live,exclude=None):
        self.live,self.who=live,who
        if live:self.client=hw.windows_client()
        else:
            from sleutels import Mock
            self.client=Mock()
        self.server=s=hw.Fido2Server(hw.PublicKeyCredentialRpEntity(id=e34.RP_ID,name='V-SEC E55 test'),
            verify_origin=lambda o:o==e34.ORIGIN)
        s.timeout=90000
        s.allowed_algorithms=[hw.PublicKeyCredentialParameters(type=hw.PublicKeyCredentialType.PUBLIC_KEY,alg=-7)]
        options,state=s.register_begin(hw.PublicKeyCredentialUserEntity(id=uuid.uuid4().bytes,name='E55-'+job(who)),
            credentials=[exclude] if exclude else None,resident_key_requirement=hw.ResidentKeyRequirement.DISCOURAGED,
            user_verification=hw.UV,authenticator_attachment=hw.AuthenticatorAttachment.CROSS_PLATFORM)
        creation=replace(options.public_key,hints=hw.HINT)
        if exclude:check(creation.exclude_credentials[0].id==exclude.credential_id,'exclusion')
        reply=self.client.make_credential(creation)
        data=s.register_complete(state,reply)
        self.cred=data.credential_data
        check(self.cred is not None and self.cred.public_key[3]==-7 and self.cred.credential_id==reply.raw_id and int(data.flags)&5==5,'registration')
        self.credential=bytes(self.cred)
        self.id=sha(self.credential)
        self.count=data.counter
    def sign(self,t):
        sendmsg(f"Employee {self.who} | {job(self.who)} | Customer {t['invoice']} | {labels(t['fields'])}")
        sendmsg('Recipient '+t['destination_sha256'])
        if self.live and input('Compare the fields and recipient. Type YES only for the test shown. ').strip()!='YES':
            raise RuntimeError('operator stopped')
        opts,state=self.server.authenticate_begin([self.cred],user_verification=hw.UV,challenge=e34.challenge(t))
        self.started=time.perf_counter_ns()
        answer=self.client.get_assertion(replace(opts.public_key,hints=hw.HINT)).get_response(0)
        self.approval_ms=(time.perf_counter_ns()-self.started)/1e6
        self.server.authenticate_complete(state,[self.cred],answer)
        ad=answer.response.authenticator_data
        check(answer.raw_id==self.cred.credential_id and int(ad.flags)&5==5 and ad.counter>self.count,'assertion UV/UP/counter')
        self.count=ad.counter
        return dict(answer)

def execute(report,tmp,live):
    report['phase']='data'
    kind=sys.argv[2]
    source=Path(sys.argv[3]).resolve() if kind=='telnova-v0.4' else None
    if source:check(not source.is_relative_to(ROOT) and sealed.digest(source)==sealed.ORIGINAL,'v0.4 file required outside kit')
    folder=tmp/'sealed'
    devices=keys55.devices(live)
    sendmsg('Provisioning a new '+kind+' store. The writer will exit before release.')
    (saved,expected,roledata,patterns,envelopes),report['writer_process']=keys55.invoke(keys55.provision,folder,kind,source,live,devices)
    report.update(roles=roledata,envelopes_sha256=envelopes,copies={})
    report['store']=saved['store']
    report['storage']=saved
    report['writer_active_readback']=saved['active']
    truth={(i,f):v for i,rec in expected.items() for f,v in rec.items() if f in sealed.ACTIVE}

    sendmsg(f"Input {saved['input']} | {saved['verified']:,} customers | {saved['active']:,} active fields")
    report['phase']='register A'
    ready(live,'[1/4] Insert only key A. Register it for Finance. Choose the external security key in Windows.')
    a=Staff('A',live)
    report['phase']='register B'
    ready(live,'[2/4] Remove A. Insert only key B. Register it for Sales and leave it connected.')
    b=Staff('B',live,a.cred)
    check(a.cred.credential_id!=b.cred.credential_id and a.cred.public_key!=b.cred.public_key,'distinct credentials')
    keys={'A':a,'B':b}
    receivers={u:X25519PrivateKey.generate() for u in USERS}
    report['credentials']={u:{'public':k.credential.hex(),'registration_counter':k.count,
        'destination':sha(der(receivers[u]))} for u,k in keys.items()}
    check(not {a.id,b.id}.intersection(v['credential_sha256'] for v in roledata.values()),'separate credentials')
    lab=Lab(folder/'staff.sqlite',{u:{k.id:k.credential} for u,k in keys.items()},receivers,live,folder,saved["store"],devices)
    start=now()
    report['store']=lab.reg['store']
    report['day']=day(start)
    def budgets():
        check(day(now())==report['day'],'test crossed midnight')
        return {u:count(lab.path,u,start) for u in USERS}
    try:
        report['phase']='provision'
        for u,job in USERS.items():assign(lab.path,u,job)
        with tx(lab.path) as db:
            db.executemany('insert into spent(id,digest,staff,d) values(?,?,?,?)',
                [(token(),token(),u,day(start)) for u in USERS for _ in range(199)])
        report['phase']='copy before'
        report['copies']['before']=witness55.run(folder,saved,patterns,expected,live,devices,'before')
        report['preloaded']=budgets()
        check(report['preloaded']=={'A':199,'B':199},'preload')
        sendmsg('Both daily counts start at 199. The final evidence will reveal the four synthetic fields.')
        for who,other in [('B','A'),('A','B')]:
            report['phase']='employee '+who
            if who=='B':ready(live,'[3/4] Insert only B. Sign three requests as Sales.')
            else:ready(live,'[4/4] Insert only A. Sign three requests as Finance.')
            key=keys[who]
            sendmsg('Expected recipient '+who+': '+report['credentials'][who]['destination'])
            def test(label,q,reason):
                ts=now()
                out=lab.request(q,ts,receivers[who],truth)
                row=dict(user=who,case=label,at=ts,approval=q['task']['approval_id'],budget=budgets(),**out)
                if label=='valid':
                    row.update(employee_prompt_ms=key.approval_ms,elapsed_from_employee_prompt_ms=(time.perf_counter_ns()-key.started)/1e6)
                report['rows'].append(row)
                check(out['reason']==reason,label+' '+out['reason'])
                if reason=='released':
                    check(out['fields']==TASKS[who][1] and out['shares']==4 and out['plaintext_bytes']>0,label)
                else:
                    check(out['shares']==out['plaintext_bytes']==out['ciphertext_bytes']==0 and not out['fields'],label)
                if label in ('mixed','other-user','other-destination','other-customer'):
                    row['roles']={}
                    for r in 'AB':
                        why,shares=lab.ask_role(r,q,now())
                        check(why==reason and shares=={},'role denial '+label)
                        row['roles'][r]=why
                expected={'A':199,'B':199 if who=='B' else 200}
                if label in ('valid','replay','over-limit'):expected[who]=200
                check(row['budget']==expected,'per-employee budget')
            messages=['1/3 MIXED. Includes forbidden fields. Expect full refusal even after signing.',
                      '2/3 ALLOWED. Expect both permitted fields and opening 200 for this employee.',
                      '3/3 LIMIT. One permitted field after opening 200. Expect refusal.']
            for j,fields in enumerate(TASKS[who]):
                report['phase']=f'{who} task {j+1}'
                if live and j==2:
                    ready(True,'For the final employee signature insert only '+who+'.')
                sendmsg('\n'+messages[j])
                q=issue(lab.reg,who,key,CUSTOMER,fields,now(),ttl=300)
                report['proofs'].append({'task':q['task'],'assertion':q['proof']})
                if j==0:
                    test('mixed',q,'fields')
                    sendmsg('Denied in full. Zero shares. Count remains at 199.')
                elif j==1:
                    test('other-user',dict(q,user=other),'identity')
                    test('other-destination',dict(q,dest=der(receivers[other])),'destination')
                    test('other-customer',dict(q,customer='00000001'),'scope')
                    test('valid',q,'released')
                    test('replay',q,'replay')
                    sendmsg('Read only '+labels(fields)+'. Changed employee, recipient, customer and replay all denied.')
                else:
                    test('over-limit',q,'limit')
                    sendmsg('Attempt 201 denied. Daily counts '+str(budgets()))
        report['final']=budgets()
    finally:
        report['worker_events']=lab.events
        report['roles_exited']=all(e['exit']==0 for e in lab.events)
    report['phase']='copy after'
    report['copies']['after']=witness55.run(folder,saved,patterns,expected,live,devices,'after')
    check(sha((folder/'roles.json').read_bytes())==envelopes,'envelope changed')
    report['receipts']=lab.receipts
    check(receipt55.verify(report,source,folder/'data')==4,'receipt readback')

def verify(d):
    check_area(d)
    check(d['edition']==EDITION and d['kit']==KIT_HASH and d['sources']==sources(),'source mismatch')
    check(d['mode'] in ('simulation','hardware'),'mode')
    check([r['user'] for r in d['rows']]==list('B'*7+'A'*7),'employee order')
    witness55.verify(d)
    events=d['worker_events']
    check(d['roles_exited'] and len(events)==20 and all(e['exit']==0 for e in events),'process exits')
    for who in 'AB':
        rows=[r for r in d['rows'] if r['user']==who]
        for role in 'AB':
            group=[e for e in events if e['employee']==who and e['role']==role]
            check([e['claimed'] for e in group]==[who,'B' if who=='A' else 'A',who,who,who],'presented identity')
            check([e['reason'] for e in group]==['fields','identity','destination','scope','ok'],'role checks')
            check([e['approval'] for e in group]==[r['approval'] for r in rows[:5]],'role binding')
            check(not any(e['log'] for e in group[:4]),'unauthorized unlock')
            log=group[4]['log']
            check(log['flags']&5==5 and log['credential_sha256']==d['roles'][role]['credential_sha256'],'release credential')
    check(d['final']=={'A':200,'B':200} and d['preloaded']=={'A':199,'B':199},'budgets')
    check(len(d['proofs'])==6 and len(d['rows'])==14,'complete')
    check(len({x['task']['approval_id'] for x in d['proofs']})==6,'unique proofs')
    check(len({v['destination'] for v in d['credentials'].values()})==2,'destinations')
    check(len({v['public'] for v in d['credentials'].values()})==2,'credentials')
    reasons=['fields','identity','destination','scope','released','replay','limit']
    for who in ('A','B'):
        entry=d['credentials'][who]
        cred=bytes.fromhex(entry['public'])
        verifier=e34.ApprovalVerifier(cred)
        check(verifier.credential.public_key[3]==-7,'ES256 only')
        verifier.counter=entry['registration_counter']
        proofs=[p for p in d['proofs'] if p['task']['agent_label']==who]
        check(len(proofs)==3,'proofs')
        for n,p in enumerate(proofs):
            t=p['task']
            check(t['type']==DOMAIN and t['fields']==TASKS[who][n] and t['agent_key']==sha(cred)
                and t['destination_sha256']==entry['destination'] and t['invoice']==CUSTOMER
                and t['purpose'].split('/')[:3]==[d['store'],d['day'],USERS[who]],'approval binding')
            check(verifier.check(t,p['assertion'])[0],'ES256 signature')
            answer=AuthenticationResponse.from_dict(p['assertion'])
            check(answer.raw_id==verifier.credential.credential_id and answer.response.client_data.origin==e34.ORIGIN,'credential or origin')
            ad=answer.response.authenticator_data
            check(int(ad.flags)&5==5,'presence & UV')
            for edit in (dict(invoice='00000428'),dict(fields=['email']),dict(destination_sha256='0'*64)):
                check(not e34.ApprovalVerifier(cred).check(dict(t,**edit),p['assertion'])[0],'signature mutation')
        rows=[r for r in d['rows'] if r['user']==who]
        check([r['reason'] for r in rows]==reasons,'results')
        check([r['case'] for r in rows]==['mixed','other-user','other-destination','other-customer','valid','replay','over-limit'],'cases')
        for i,r in enumerate(rows):
            t=proofs[0 if i==0 else 2 if i==6 else 1]['task']
            check(r['approval']==t['approval_id'] and r['at']<t['not_after'] and day(r['at'])==d['day'],'approval/time')
            target={'A':199,'B':200 if who=='A' else 199}
            if i>=4:target[who]=200
            check(r['budget']==target,'budget isolation')
            if i<4:check(r['roles']=={'A':reasons[i],'B':reasons[i]},'roles')
            if i==4:
                check(r['fields']==TASKS[who][1] and r['shares']==4 and r['ciphertext_bytes']==sum(sealed.WIDTH[sealed.ACTIVE.index(f)] for f in TASKS[who][1]) and r['plaintext_bytes']>0,'release')
            else:check(not r['fields'] and r['shares']==r['ciphertext_bytes']==r['plaintext_bytes']==0,'denial')

def main(mode):
    check(mode in ('simulation','hardware'),'mode')
    live=mode=='hardware'
    if live:
        sendmsg('V-SEC | E55 | Finance A and Sales B | synthetic data only')
        sendmsg('Four registrations, six employee signatures and repeated role unlocks. Only synthetic tests.')
        sendmsg('Choose the external security key. Enter the PIN only in Windows. Cancel if unsure.')
        sendmsg('Sign only the listed tests. Evidence intentionally reveals four synthetic values.')
        if input('Type START and press Enter to begin. ').strip()!='START':return 2
    rid=dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%SZ-')+token()[:8]
    out=ROOT/'results'/Path(sys.argv[2]).name/mode/rid
    out.mkdir(parents=True)
    d=dict(edition=EDITION,id=rid,mode=mode,passed=False,phase='start',rows=[],proofs=[],kit=KIT_HASH,
           sources=sources())
    try:
        execute(d,out,live)
        d['phase']='verify'
        verify(json.loads(canon(d)))
        d.update(passed=True,phase='complete')
    except BaseException as ex:
        d['exception']=type(ex).__name__
        sendmsg('INCOMPLETE / FAIL - '+d['phase']+' - '+type(ex).__name__)
        if isinstance(ex,RuntimeError):sendmsg(str(ex)[:100])
    finally:
        if not d['passed']: d.pop('receipts',None)
        result=out/'measurement.json'
        result.write_bytes(canon(d)+b'\n')
        (out/'SHA256SUMS.txt').write_text(sha(result.read_bytes())+'  measurement.json\n',encoding='ascii')
        with zipfile.ZipFile(out.with_suffix('.zip'),'x',zipfile.ZIP_DEFLATED) as z:
            for p in [result,out/'SHA256SUMS.txt']:z.write(p,p.name)
        zpath=out.with_suffix('.zip')
        zpath.with_suffix('.zip.sha256').write_bytes((sha(zpath.read_bytes())+'  '+zpath.name+'\n').encode('ascii'))
        sendmsg(str(out.with_suffix('.zip')))
    if d['passed']:
        verify_zip(zpath,mode,sys.argv[3] if len(sys.argv)>3 else None)
        sendmsg('E55 PASS '+mode+' | 2 releases, 12 refusals, 16 direct role denials. Both counts at 200.')
    return 0 if d['passed'] else 1

EDITION='E55-public-en-1.1'
def check_area(d):
    check(sealed.ORIGINAL=='2f756f940ff9ea17e0374d6d1698b0c2878fa565867a206a358365458fa036a7','v0.4 pin')
    a=d['storage']
    kind=a['input']
    n=512 if kind=='quick' else 6200000
    check(kind in ('quick','generated','telnova-v0.4'),'input')
    check(a['original_sha256']==(sealed.ORIGINAL if kind=='telnova-v0.4' else None),'input hash')
    check(a['store']==d['store'] and a['verified']==n and a['active']==d['writer_active_readback']==4*n and
          a['units']==5*n and a['bytes']==1024*n and a['columns']==58 and a['restricted_columns']==54,'storage totals')
    check(a['source']=={k:sealed.digest(ROOT/k) for k in ('Scale.cs','Scale.csproj','store.py','PROTOCOL.md')},'writer files')
    check(len(a['parts'])==(1 if n==512 else 4),'segments')
    for j,item in enumerate(a['parts']):
        check(item['name']==f'segment-{j+1:02d}.vsec' and len(item['sha256'])==64 and
              item['rows']==min(n,sealed.PART) and item['bytes']==item['rows']*1024,'segment')
def sources():
    names=['trial.py','population.py','helpdesk.py','launch.py','requirements.txt','PROTOCOL.md','Observer.cs','keys55.py','witness55.py','receipt55.py','store.py','Scale.cs','Scale.csproj',
           '1-Simulation.cmd','2-YubiKeys.cmd','3-Verify.cmd','FILES.sha256']
    return {n:sha((ROOT/n).read_bytes()) for n in names}

def verify_zip(path,mode=None,table=None):
    """Treat evidence as data only. Do not extract files or import from a submitted ZIP."""
    import re
    check(path.is_file() and 0<path.stat().st_size<=2_000_000,'archive size')
    with zipfile.ZipFile(path) as z:
        check(sorted(z.namelist())==['SHA256SUMS.txt','measurement.json'],'archive layout')
        check(all(i.file_size<=1_000_000 and i.compress_type in (0,8) for i in z.infolist()),'entry size/type')
        raw=z.read('measurement.json')
        check(z.read('SHA256SUMS.txt').decode('ascii').split()==[sha(raw),'measurement.json'],'measurement hash')
    d=json.loads(raw)
    check(raw==canon(d)+b'\n','canonical measurement')
    check(d['passed'] is True and d['phase']=='complete' and 'exception' not in d,'incomplete report')
    check(re.fullmatch('[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}',d['id']),'run id')
    if mode:check(d['mode']==mode,'wrong mode')
    verify(d)
    if d['storage']['input']=='telnova-v0.4' and not table:
        table=input('Path to the pinned TelNova v0.4 customer table: ').strip().strip('"')
    check(receipt55.verify(d,table)==4,'public release data')
    print('Reconstructed all four approved fields and matched the input.')
    print('VERIFIED',d['mode'],d['id'],sha(path.read_bytes()),flush=True)
    print('Checked signatures and report consistency. Device provenance is not attested.')
    return d

if __name__=='__main__':
    mode=sys.argv[1]
    if mode=='verify':
        verify_zip(Path(sys.argv[2]),table=sys.argv[3] if len(sys.argv)>3 else None)
    else:
        sys.exit(main(mode))

