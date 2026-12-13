"""Offline checker. Python 3.12 with fido2 and cryptography. No gateway imports."""
import base64, json, hashlib, zipfile, sys
from pathlib import Path
sys.path[:0]=[str(Path(__file__).resolve().parent/'dep'),str(Path(__file__).resolve().parent/'dep'/'.local'/'packages')]
from fido2.webauthn import AttestedCredentialData
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

def check(ok,why):
    if not ok: raise ValueError(why)
def raw(s): return base64.urlsafe_b64decode(s+'===')
def h(b): return hashlib.sha256(b).digest()
def j(x): return json.dumps(x,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
def hx(x):return h(j(x)).hex()
def ed(pk,sig,msg):Ed25519PublicKey.from_public_bytes(bytes.fromhex(pk)).verify(bytes.fromhex(sig),msg)
def assertion(public,answer,challenge,rp,prev):
    cred=AttestedCredentialData(bytes.fromhex(public))
    check(cred.credential_id==raw(answer["rawId"]) and cred.public_key[3]==-7,"credential")
    res=answer['response']
    c=raw(res['clientDataJSON'])
    data=json.loads(c)
    check(data['type']=='webauthn.get' and data['origin']=='https://'+rp and
          raw(data['challenge'])==challenge and not data.get("crossOrigin",False),"challenge and origin")
    auth=raw(res['authenticatorData'])
    check(auth[:32]==h(rp.encode()) and auth[32]&5==5 and not answer['clientExtensionResults'],"rp, UP, UV or extension export")
    cred.public_key.verify(auth+h(c),raw(res['signature']))
    counter=int.from_bytes(auth[33:37],'big')
    check(counter>prev,"counter")
    return counter


import argparse, copy
from cryptography.exceptions import InvalidSignature
ROOT=Path(__file__).resolve().parent
REFERENCE="d9600addaf6feda26402bd77823ad72447b3c6580ee52560b417adde12b5cd65"
WRITER="c66ba3b8c8d910473c36c1fed31b3d2e80763c460ab76711dc3e8c06192174a6"
TABLE="2f756f940ff9ea17e0374d6d1698b0c2878fa565867a206a358365458fa036a7"

def digest(path):
    with path.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()

def decisions(d,expected):
    check(d['status']=='PASS' and d['phase']=='complete' and d['source_exit']==0 and
          d['mode']==expected and expected in ('simulation','hardware') and d['provisioner']['exit']==0,'completion')
    s=d['storage']
    n={'quick':512,'telnova-v0.4':6200000}[d['kind']]
    check(s['input']==d['kind'] and s['original_sha256']==(TABLE if n>512 else None) and
          len(bytes.fromhex(s['writer']))==32 and s['verified']==n and s['units']==5*n and s['active']==4*n and
          s['bytes']==1024*n and s['columns']==58 and s['restricted_columns']==54 and
          s['store']==d['registry']['run'],'store')
    check(len(s['parts'])==(1 if n==512 else 4) and d['post']==[p['sha256'] for p in s['parts']],'segments')
    for num,p in enumerate(s['parts'],1):
        check(p['name']=='segment-%02d.vsec'%num and len(bytes.fromhex(p['sha256']))==32 and
              p['rows']==min(1550000,n) and p['bytes']==p['rows']*1024,'segment')
    reg=d['registry']
    check(len(d['approvals'])==6 and len(d['rows'])==14,"count")
    dest={u:h(bytes.fromhex(v)).hex() for u,v in reg['dest'].items()}
    check(dest['A']!=dest['B'] and reg['roles']['A']['pk']!=reg['roles']['B']['pk'],"different keys")
    users={'A':'Finance','B':'Sales'}
    fields={'A':[['openstaand_bedrag','naam','telefoon'],['openstaand_bedrag','iban'],['openstaand_bedrag']],
            'B':[['naam','openstaand_bedrag','iban'],['naam','telefoon'],['naam']]}
    counters={u:[x['counter']] for u,x in reg['staff'].items()}
    roles={u:[v['counter']] for u,v in d['setup'].items()}
    check(len(set(x['task']['id'] for x in d['approvals']))==6,'unique approvals')
    for idx,ap in enumerate(d['approvals']):
        u='BBBAAA'[idx]
        t=ap['task']
        check(t['run']==reg['run'] and t['fields']==fields[u][idx%3] and t['customer']=='00000427' and
              t['job']==users[u] and t['recipient']==dest[u] and t['user']==u and t['purpose']=='synthetic customer service','identity or scope')
        pk=reg['staff'][u]['public']
        obj=dict(type='vsec-e59-1',approval_id=t['id'],invoice=t['customer'],fields=t['fields'],
                 agent_label=u,agent_key=h(bytes.fromhex(pk)).hex(),destination_sha256=dest[u],not_after=t['expires'],
                 purpose='One synthetic gateway lookup | '+users[u]+' | '+hx(t))
        wrong_assertion(reg['staff']['B' if u=='A' else 'A']['public'],ap['assertion'])
        counters[u].append(assertion(pk,ap['assertion'],h(j(obj)),'approve.vsec.test',counters[u][-1]))
    budget={'A':199,'B':199}
    projections=[]
    result=[]
    for i,row in enumerate(d['rows']):
        pos=i%7
        u='B' if i<7 else 'A'
        other='A' if u=='B' else 'B'
        case=['mixed','other-user','other-recipient','other-customer','valid','replay','over-limit'][pos]
        reason=['fields','signature','signature','signature','ok','replay','limit'][pos]
        ap=d['approvals'][i//7*3+[0,1,1,1,1,1,2][pos]]
        task=ap['task'].copy()
        if pos==1: task['user']=other
        if pos==2: task['recipient']=dest[other]
        if pos==3: task['customer']='00000428'
        req=dict(task=task,sig=hx(ap['assertion']))
        sent=row['incoming']
        doc=row['body']
        check(row['case']==case and sent==dict(req,proof=sent['proof']) and doc['decision']==reason and
              doc['request']==hx(sent) and row['votes']==dict(left=reason,right=reason),"request and decision")
        ed(d['source_key'],row['signature'],b"sealed-gateway-source-v1/"+j(doc))
        for label,r in [('left','A'),('right','B')]:
            ev=row['roles'][label]

            if pos!=4:
                check(not sent['proof'] and ev==dict(started=False,unlock=None) and doc['delivery_ns'] is None and doc['read_ns']==0,'unexpected unlock')
                continue
            check(ev['started'] and ev['exit']==0 and ev['exit_observed_ns']<=doc['delivery_ns'],'role exit')
            binding=b'VSEC-GW-ROLE-1/'+r.encode()+b'/'+j(req)
            info=reg['roles'][r]
            proof=sent['proof'][label]
            check(len(bytes.fromhex(proof['commit']))==32,'commit length')
            ed(info['pk'],proof['signature'],b'VSEC-sealed-gw-v1/'+binding+b'/'+bytes.fromhex(proof['commit']))
            alt=reg['roles']['B' if r=='A' else 'A']
            try:ed(alt['pk'],proof['signature'],b'VSEC-sealed-gw-v1/'+binding+b'/'+bytes.fromhex(proof['commit']))
            except InvalidSignature:pass
            else:raise ValueError('other role')
            unlock=ev['unlock']
            wrong_assertion(alt['credential'],unlock['assertion'])
            roles[r].append(assertion(info['credential'],unlock['assertion'],h(binding),'roles.vsec.test',roles[r][-1]))
            check(roles[r][-1]==unlock['counter'],'role counter')
        trace=[]
        if pos==4:
            budget[u]+=1
            projections.append(fields[u][1])
            check(set(sent['proof'])=={'left','right'} and set(row['recipient'])==set(fields[u][1]) and
                  len(bytes.fromhex(doc['delivery']))==32 and 0<task['expires']-row['at']<=300,'delivery')
            sizes={'openstaand_bedrag':(0,48),'iban':(48,56),'naam':(104,168),'telefoon':(272,48)}
            for f in fields[u][1]:
                start,size=sizes[f]
                trace.append(dict(segment=1,field=f,offset=426*1024+start,size=size))
                check(row['recipient'][f]==dict(tested=12,opened=[[427,f]],wrong_recipient_denials=2,
                      one_share_denials=2,changed_ciphertext_denied=True,changed_customer_denied=True,
                      changed_field_denied=True),'recipient checks')
        else:
            check(not row['recipient'] and doc['delivery'] is None,'denied')
        check(doc['controls']==(['missing','substituted','swapped'] if pos==4 else []) and
              doc['reads']==trace and doc['budget']==budget,'source accounting')
        result.append((case,reason,projections.copy(),budget.copy()))
    relay=d['relay']
    check(relay['exit']==0 and relay['platform']=={'linux':'Linux','local':'Windows'}[d['route']] and
          relay['positive_controls']==16 and relay['frames']==114 and relay['exact_field_pattern_hits']==0 and
          relay['sha256']==d['sources']['relay.py'],'relay report')
    return result,dict(id=d['id'],mode=d['mode'],employee_counters=counters,role_counters=roles,
          source_receipts=len(result),projections=projections,budget=budget,platform=relay['platform'],
          bytes_by_request=[sum(i['size'] for i in r['body']['reads']) for r in d['rows']])


import hmac
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey,X25519PublicKey
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

def inventory():
    out={}
    for f in ROOT.rglob('*'):
        n=f.relative_to(ROOT).as_posix()
        if n.startswith(('results/','dep/.local/')) or n=='FILES.sha256':continue
        if f.is_file():out[n]=digest(f)
    return out

def wrong_assertion(pk,ans):
    other=AttestedCredentialData(bytes.fromhex(pk))
    x=ans['response']
    try:other.public_key.verify(raw(x['authenticatorData'])+h(raw(x['clientDataJSON'])),raw(x['signature']))
    except InvalidSignature:return
    raise ValueError('other credential accepted')

def kdf(key,info):
    return hmac.digest(hmac.digest(bytes(32),key,'sha256'),info+b'\x01','sha256')

def disclosures(d,table,segments):
    from receipt55 import expected
    expected_values=expected(d['kind'],table)
    check(set(d['disclosures'])=={'A','B'},'two recipients')
    total=0
    for idx,who in ((4,'B'),(11,'A')):
        row=d['rows'][idx]
        sent=row['incoming']
        task=sent['task']
        out=d['disclosures'][who]
        key=X25519PrivateKey.from_private_bytes(bytes.fromhex(out['private_test_key']))
        dest=key.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
        check(h(dest).hex()==task['recipient'],'test recipient')
        reply=out['reply']
        check(set(reply)=={'blocks','parts'} and hx(reply)==row['body']['delivery'],'delivery digest')
        fields=set(task['fields'])
        check(set(reply['blocks'])==set(out['units'])==fields and set(reply['parts'])=={'left','right'},'scope')
        for rec in row['body']['reads']:
            f=rec['field']
            u='vsec-e55-finance-sales-v1.1/'+d['storage']['store']+'/'+f+'/0427'
            check(out['units'][f]==u,'unit')
            block=bytes.fromhex(reply['blocks'][f])
            check(len(block)==rec['size'],'block size')
            if segments:
                with (segments/'segment-01.vsec').open('rb') as stream:
                    stream.seek(rec['offset'])
                    check(stream.read(rec['size'])==block,'segment offset')
            items=[]
            for l,r in [('left','A'),('right','B')]:
                pack=reply['parts'][l]
                check(set(pack)==fields and hx(pack)==sent['proof'][l]['commit'],'role commitment')
                wrap={a:bytes.fromhex(b) for a,b in pack[f].items()}
                check(set(wrap)=={'nonce','eph','ct','ad'} and wrap['ad']==j([r,task,f]),'AD')
                shared=key.exchange(X25519PublicKey.from_public_bytes(wrap['eph']))
                share=AESGCM(kdf(shared,b'vsec-release')).decrypt(wrap['nonce'],wrap['ct'],wrap['ad'])
                check(len(share)==32,'share size')
                try:AESGCM(kdf(share,u.encode())).decrypt(block[:12],block[12:],u.encode())
                except InvalidTag:pass
                else:raise ValueError('one contribution opened a block')
                items.append(share)
            plain=AESGCM(kdf(bytes(x^y for x,y in zip(*items,strict=True)),u.encode())).decrypt(block[:12],block[12:],u.encode())
            val=expected_values[f]
            check(plain==len(val).to_bytes(2,'little')+val+bytes(rec['size']-30-len(val)),'unexpected value')
            total+=1
    check(total==4,'four values')
    return total

def verify(d,table,segments=None,rehash=True):
    check(d['sources']==inventory() and d['route']=='linux','source files or route')
    check(d['kind'] in ('quick','telnova-v0.4') and d['mode'] in ('simulation','hardware'),'scope')
    check(d['storage']['source']=={name:d['sources']['dep/'+name] for name in ('Scale.cs','Scale.csproj','store.py','PROTOCOL.md')},'writer source')
    check(len({AttestedCredentialData(bytes.fromhex(c)).credential_id for c in
               [x['credential'] for x in d['registry']['roles'].values()]+[x['public'] for x in d['registry']['staff'].values()]})==4,'credential reuse')
    if d['mode']=='hardware':
        check(d['kind']=='telnova-v0.4' and len(bytes.fromhex(d['commit']))==20,'commit required')
    rows,summary=decisions(d,d['mode'])
    s=d['storage']
    if segments and rehash:
        for p in s['parts']:check(digest(segments/p['name'])==p['sha256'],'segment hash')
    check(set(d['copies'])=={'before','after'},'both copies')
    for phase,x in d['copies'].items():
        c=x['C1']
        files=c['inventory']
        check(c['hits']==0 and c['worker']['exit']==0 and c['delivered']==0 and c['positive']==4 and c['patterns']==68
              and c['record_count']==s['verified'] and c['position_reveals_id'] and len(files)==c['files']
              and sum(files.values())==c['bytes']>=s['bytes'],'C1')
        prefix='results/'+d['id']+'/'
        names=['staff.sqlite','sealed/roles.json','sealed/store.json']+(['session.json'] if phase=='after' else [])
        check(all(prefix+n in files for n in names) and all(f in files for f in d['sources']),'copied files')
        check(all(files[prefix+'sealed/data/'+p['name']]==p['bytes'] for p in s['parts']),'copied store')
        c4=x['C4']
        check(c4['worker']['exit']==0 and c4['paths_only']==(d['mode']=='hardware') and
              c4['counts']==dict(readback=15,changed=15,customer=15,field=15),'C4')
        for role,case in [('A','C2'),('B','C3')]:
            log=d['setup'][role]
            check(log['flags']&5==5 and log['registration_flags']&5==5 and log['counter']>log['registration_counter']
                  and log['credential_sha256']==h(bytes.fromhex(d['registry']['roles'][role]['credential'])).hex(),'registration')
            single=x[case]
            check(single['started']==[role] and single['refused']==15 and single['delivered']==0 and
                  single['C5']==['wrapped','nonce','salt','id','store'],'single role or tamper')
            for event in (single,c4['keys'][role]):
                check(event['exit']==0 and event['flags']&5==5 and event['credential_sha256']==log['credential_sha256'],'control key')
    summary['values_matched']=disclosures(d,table,segments)
    summary['segment_files_supplied']=bool(segments)
    return summary

def read(file):
    with zipfile.ZipFile(file) as z:
        check(z.namelist()==['measurement.json','SHA256SUMS.txt'] and z.getinfo('measurement.json').file_size<12_000_000,'layout')
        body=z.read('measurement.json')
        check(z.read('SHA256SUMS.txt')==(h(body).hex()+'  measurement.json\n').encode(),'checksum')
    data=json.loads(body)
    check(j(data)==body,'canonical evidence')
    return data

if __name__=='__main__':
    sys.path[:0]=[str(ROOT/'dep'),str(ROOT/'dep'/'.local'/'packages')]
    print(json.dumps(verify(read(Path(sys.argv[1])),Path(sys.argv[2]),Path(sys.argv[3]) if len(sys.argv)>3 else None),indent=2))
