# E53 adaptation of the E51 source in ORIGIN.json. See CHANGES.md.
"""Independent check of signed local observations. No project imports, no private keys."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent/'.local'/'packages'))
sys.path.insert(0,str(Path(__file__).resolve().parent))
from lock53 import BASELINE,PROTOCOL,verify_report_sources,check_cases
import sys,json,hashlib,datetime
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey
from fido2.webauthn import AttestedCredentialData,PublicKeyCredentialRpEntity,UserVerificationRequirement,AuthenticationResponse
from fido2.server import Fido2Server
def require(ok,error):
    if not ok:raise ValueError(error)
def canon(x):return json.dumps(x,ensure_ascii=False,sort_keys=True,separators=(',',':')).encode()
def h(b):return hashlib.sha256(b).hexdigest()
def at(s):return datetime.datetime.fromisoformat(s).timestamp()
from fido2.webauthn import AuthenticatorData, CollectedClientData
from collections import Counter

def role_assertion(cred,proof):
    data=AuthenticatorData(bytes.fromhex(proof['auth']))
    client=CollectedClientData(bytes.fromhex(proof['client']))
    require(client.type=='webauthn.get' and client.origin=='https://roles.vsec.test','role origin')
    require(client.challenge.hex()==proof['challenge'] and len(client.challenge)>=16,'challenge')
    require(data.rp_id_hash.hex()==h(b'roles.vsec.test') and int(data.flags)&5==5,'user verification')
    require(cred.public_key[3]==-7 and cred.credential_id.hex()==proof['credential'],'role credential')
    cred.public_key.verify(bytes(data)+client.hash,bytes.fromhex(proof['signature']))
    return data.counter

def digest(x):return h(canon(x))
def read(pub,m):
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub)).verify(bytes.fromhex(m['sig']),canon(m['body']))
    return m['body']
def closed(exit,pid):
    require(exit['exit_code']==0 and exit['pid']==pid and exit['input_open'] and exit['eof'],'observed exit')
def verify(folder,raw=None):
    if raw is None:raw=(folder/'report.json').read_bytes()
    report=json.loads(raw)
    require(report['passed'] and report['commit']==BASELINE and report['mode'] in ('simulation','hardware') and report['phase']=='complete','complete')
    verify_report_sources(report)
    check_cases(report)
    root=Path(__file__).resolve().parent
    require(h((root/'PROTOCOL.md').read_bytes())==report['hashes']['PROTOCOL.md']==PROTOCOL,'protocol')
    for f in ['controle','eindproef','combi_rol','ontvangst_rol','eenmalig','eenmalig_rol','eenmalig_client','processen','verwijzingen','vaste_lengte','sleutels']:
        where=root
        require(h((where/(f+'.py')).read_bytes())==report['hashes'][f+'.py'],'source')
    cfg=report['registration']
    require(report['writer']['result']['count']==96,'sizing')
    for m in [*report['enroll'].values(),report['writer']['exit']]:closed(m,m['pid'])
    web=Fido2Server(PublicKeyCredentialRpEntity(id='approve.vsec.test',name='VSEC approvals'),verify_origin=lambda x:x=='https://approve.vsec.test')
    cred=AttestedCredentialData(bytes.fromhex(cfg['approver']))
    require(cred.public_key[3]==-7,'approval algorithm')
    creds={r:AttestedCredentialData(bytes.fromhex(report['role_evidence'][r]['credential'])) for r in 'AB'}
    require(len({c.credential_id for c in [cred,*creds.values()]})==3,'distinct credentials')
    rolecounts={}
    for role,credential in creds.items():
        evidence=report['role_evidence'][role]
        ev=evidence['keys'][role]
        require(ev['prf_enabled'] and ev['registration_flags']&5==5 and len(ev['prf_calls'])==1 and ev['prf_calls'][0]['prf_returned'],'enroll')
        rolecounts[role]=role_assertion(credential,evidence['assertion'])
        require(rolecounts[role]==ev['prf_calls'][0]['counter']>ev['registration_counter'],'first counter')
    dest=h(bytes.fromhex(cfg['dest']))
    rows=report['cases']
    require([r['tag'] for r in rows]==['before','first','after','repeat','new-nonce','amount','iban','428','destination'],'coverage')
    reasons=['no-approval','released','no-approval','binding','binding','scope','scope','scope','destination']
    counts=Counter()
    observations=[]
    require(cfg['mode']==report['mode'] and cfg['run']==report['run_id'],'run identity')
    require(cfg['roles']=={r:h(bytes(creds[r])) for r in 'AB'},'registered role pair')
    seen=set()
    grants=set()
    ledger=[]
    earlier={}
    prev=report['writer']['exit']['observed_utc']
    for row,reason in zip(rows,reasons):
        tag=row['tag']
        require(at(prev)<=at(row['start'])<=at(row['end']),'order')
        prev=row['end']
        task=row['task']
        request=task['request']
        approved=row['approved_request']
        pubs=task['pubs']
        grant=task['approval']
        rbody=read(cfg['agent'],request)
        counts['requests']+=1
        require(rbody['agent']==cfg['agent'] and rbody['invoice']==(428 if tag=='428' else 427) and rbody['field']==(tag if tag in ('iban','amount') else 'status'),'scope')
        require((rbody['dest']!=cfg['dest'])==(tag=='destination'),'destination')
        require(bool(grant)==(reason!='no-approval'),'presence')
        if tag=='after':require(request==earlier['first']['task']['request'],'same after')
        replay='first' if tag not in ('before','first','after') else None
        if grant:
            rec=grant['record']
            org=earlier[replay] if replay else row
            if replay:
                require(grant==org['task']['approval'] and approved==org['approved_request'],'same approval')
                require((request!=approved)==(tag!='repeat'),'retry')
                require((rbody['nonce']!=approved['body']['nonce'])==(tag=='new-nonce'),'new nonce')
            else:
                require(rec['approval_id'] not in grants,'id')
                grants.add(rec['approval_id'])
                require(rbody['nonce']==approved['body']['nonce'],'matching nonce')
            signed=read(cfg['agent'],approved)
            require(signed==dict(agent=cfg['agent'],invoice=427,field='status',dest=cfg['dest'],nonce=signed['nonce']),'allowed request')
            purpose='Monthly payment status report | single use | '+cfg['mode']+' | '+digest(dict(store=cfg['store'],request=approved,workers=org['task']['pubs'],receipt=org['receipt_key'],authority=cfg['authority'],run=cfg['run'],roles=cfg['roles']))
            require(rec['purpose']==purpose and rec['invoice']==427 and rec['agent_label']=='Grok' and rec['fields']==['status'] and rec['type']=='vsec-approval/v1','approval')
            require(rec['agent_key']==cfg['agent'] and rec['destination_sha256']==dest and rec['not_after']>at(report['end']),'intent')
            _,state=web.authenticate_begin([cred],user_verification=UserVerificationRequirement.REQUIRED,challenge=hashlib.sha256(canon(rec)).digest())
            web.authenticate_complete(state,[cred],AuthenticationResponse.from_dict(grant['assertion']))
            counts['assertions_including_retries']+=1
        active=tag=='first'
        if active:
            evidence=report['approval_evidence']
            ct=evidence['counter']
            assertion=AuthenticationResponse.from_dict(grant['assertion'])
            require(assertion.response.authenticator_data.counter==ct['assertion']>ct['registration'] and ct['status']=='increased','counter')
            require(row['receipt_key']==cfg['receipt'] and row['both_done_ns']<=row['confirm_ns']<=row['sent_ns']<row['both_done_ns']+5000000000,'confirmation deadline')
            require(report['broker_pid'] not in [row['exits'][x]['pid'] for x in 'AB'],'process boundary')
        if active:
            binding=digest(dict(approval=rec,request=request))
            expected=[rec['approval_id'],rbody['nonce'],binding,'consumed']
            ledger.append(expected)
            d=canon(dict(args=dict(count=1,region='R001',unit=427),destination_sha256=dest,nonce=binding,not_after=1060,
                policy='e384a7e0177ea723f14dbff321d20ae1af5e5f11db3cbeca74b1c05895552745',requester='Grok',source_version=3))
            require(row['messages']['A'][1]['event']['helper_done_ns']<=row['messages']['B'][1]['event']['proof']['body']['at_ns'],'serial roles')
        require(row['ledger']=={r:sorted(ledger) for r in 'AB'},'registry')
        require(row['exits']['A']['pid']!=row['exits']['B']['pid'],'separate')
        arrivals={}
        measured={}
        for r,peer in [('A','B'),('B','A')]:
            require(pubs[r] not in seen,'worker reuse')
            seen.add(pubs[r])
            key=MLDSA65PublicKey.from_public_bytes(bytes.fromhex(pubs[r]))
            history=row['messages'][r]
            commands=row['commands'][r]
            events=[m['event'] for m in history]
            require([ev['stage'] for ev in events]==(['prepare','packed','end'] if active else ['end']),'history')
            ex=row['exits'][r]
            closed(ex,ex['pid'])
            counts['gates_exited']+=1
            prev_event=at(row['start'])
            for m,ev in zip(history,events):
                key.verify(bytes.fromhex(m['signature']),canon(ev))
                require(ev['role']==r and ev['pid']==ex['pid'] and ev['task']==digest(task),'role')
                require(prev_event<=at(ev['utc'])<=at(ex['observed_utc'])<=at(row['end']),'time')
                prev_event=at(ev['utc'])
                require(('envelope' in ev)==(ev['reason']=='released'),'early delivery')
                counts['signed_events']+=1
            require(events[0]['input_hash']==digest(task) and events[-1]['reason']==reason,'outcome')
            if not active:
                require(not commands and all('proof' not in ev and 'helper_exit' not in ev for ev in events),'early refusal')
                continue
            start,packed,end=events
            require(start['decision']==d.hex() and start['reason']=='reserved' and start['ttl_ns']==300000000000,'decision')
            key.verify(bytes.fromhex(start['sig']),d)
            counts['cosignatures']+=1
            require(len(commands)==2,'command count')
            for j,command in enumerate(commands):
                b=read(cfg['authority'],command)
                peer_sig=row['messages'][peer][0]['event']['sig']
                require(b==dict(role=r,task=digest(task),approval=rec['approval_id'],at=['before','after'][j],
                    action='allow',link=digest(history[j]),dest=cfg['dest'],
                    peer=dict(decision=d.hex(),sig=peer_sig)),'gate')
                require(events[j+1]['input_hash']==digest(command),'applied')
                counts['authority_signatures']+=1
            require(packed['state']==end['state']==expected and packed['decision_hash']==end['decision_hash']==h(d),'spent')
            p=packed['permit']
            key.verify(bytes.fromhex(p['signature']),canon(p['event']))
            helper=p['event']['helper']
            require(helper not in seen,'key reuse')
            seen.add(helper)
            require(p['event']==dict(role=r,stage='internal',task=digest(task),helper=helper,ready=digest(history[0]),before=digest(commands[0])),'helper')
            proof=read(helper,packed['proof'])
            require(proof['claimed'] and proof['role']==r and proof['binding']==binding and proof['permit']==digest(p),'helper task')
            require(proof['decision_hash']==h(d) and proof['envelope_hash']==packed['envelope_hash'] and proof['unwrapped']==1,'sealed')
            webkey=proof['webauthn']
            calls=webkey['keys'][r]['prf_calls']
            require(webkey['credential_hash']==h(bytes(creds[r])) and len(calls)==1 and calls[0]['prf_returned'],'role receipt')
            require(role_assertion(creds[r],webkey['assertion'])==calls[0]['counter']>rolecounts[r],'second counter')
            require(webkey['assertion']['challenge']!=report['role_evidence'][r]['assertion']['challenge'],'fresh assertion')
            he=packed['helper_exit']
            closed(he,proof['pid'])
            require(he['pid']!=ex['pid'] and at(start['utc'])<=at(he['observed_utc'])<=at(packed['utc']),'exit sequence')
            require(start['start_ns']<=proof['at_ns']<=packed['helper_done_ns']<=row['both_done_ns'],'monotone sequence')
            require(packed['wait_remaining_ns']<=300000000000-(packed['helper_done_ns']-start['start_ns']),'remaining budget')
            require(end['elapsed_ns']>=packed['helper_done_ns']-start['start_ns'],'end time')
            require(end['elapsed_ns']<start['ttl_ns'] and end['revoked'] is False and end['destination']==dest,'final gate')
            counts['helper_proofs']+=1
            measured[r]=dict(helper_closed_ns=packed['helper_done_ns']-start['start_ns'],final_decision_ns=end['elapsed_ns'])
            if reason=='released':
                env=end['envelope']
                require(digest(env)==packed['envelope_hash']==end['envelope_hash'] and env['ad']==h(d)+b'R001/0427'.hex(),'packaging')
                arrivals[r]=dict(event=digest(history[-1]),envelope=digest(env))
        require(row['shares']==len(arrivals) and ('receipt' in row)==active,'shares')
        counts['shares']+=len(arrivals)
        if active:
            receipt=read(row['receipt_key'],row['receipt'])
            require(receipt['protocol']=='S8-receipt-v1' and receipt['task']==digest(task) and receipt['destination']==dest and receipt['received']==arrivals,'receipt')
            require(all(at(x['observed_utc'])<=at(row['forward_utc']) for x in row['exits'].values()),'gates before forwarding')
            require(at(row['forward_utc'])<=at(receipt['utc'])<=at(row['receiver_exit']['observed_utc'])<=at(row['end']),'delivery')
            closed(row['receiver_exit'],receipt['pid'])
            counts['receipts']+=1
            reading=receipt['reading']
            require(reading['read_packs']==reading['read_refs']==int(bool(arrivals)),'read count')
            require(reading['row_digest']==(report['expected'] if arrivals else None),'value')
            if arrivals:
                scope=reading['scope']
                require(scope['opened_packs']==scope['opened_refs']==reading['hash_checks']==1 and scope['packs']==scope['refs']==96 and scope['same_target'],'scope')
                counts['readbacks']+=1
        observations.append(dict(tag=tag,reason=reason,shares=len(arrivals),times=measured))
        earlier[tag]=row
    require(len(grants)==1 and len(seen)==20 and counts['shares']==2 and counts['readbacks']==1 and counts['helper_proofs']==2 and counts['gates_exited']==18,'totals')
    return dict(passed=True,arm=report["mode"],run=report["run_id"],sha256=h(raw),counts=counts,approvals=len(grants),results=observations,
        limits='Verifies public transcripts. Local time, process closure, contents of memory, setup and readback are not independently attested.')
if __name__=='__main__':print(json.dumps(verify(Path(sys.argv[1])),indent=2))
