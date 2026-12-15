"""Offline checker. Imports no code from the server, SDKs or test kit."""
from pathlib import Path
import sys,json,hashlib,statistics,math,base64
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fido2.webauthn import AttestedCredentialData
BASE=Path(__file__).resolve().parent
def check(ok,why):
    if not ok:raise ValueError(why)
def digest(b):return hashlib.sha256(b).hexdigest()
def canonical(v):return json.dumps(v,separators=(',',':'),sort_keys=True,allow_nan=False).encode()
def signature(pub,sig,message):
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub)).verify(bytes.fromhex(sig),message)
def receipt(pk,r):
    signature(pk,r['signature'],b'E60/v1/'+r['body'].encode())
    return json.loads(r['body'])
def manifest():
    rows=(BASE/'FILES.sha256').read_text().splitlines()
    for line in rows:
        h,n=line.split('  ',1)
        p=(BASE/n).resolve()
        check(p.is_relative_to(BASE) and digest(p.read_bytes())==h,n)
    print('Manifest OK',len(rows))
def web(key,att,rp,msg):
    cred=AttestedCredentialData(bytes.fromhex(key))
    dec=lambda x:base64.urlsafe_b64decode(x+'===')
    data=dec(att['response']['authenticatorData'])
    client=dec(att['response']['clientDataJSON'])
    parsed=json.loads(client)
    check(cred.credential_id==dec(att['rawId']) and data[32]&5==5 and parsed['type']=='webauthn.get','credential')
    check(data[:32].hex()==digest(rp.encode()) and parsed['origin']=='https://'+rp and
          dec(parsed['challenge']).hex()==digest(msg),'challenge')
    cred.public_key.verify(data+hashlib.sha256(client).digest(),dec(att['response']['signature']))
def control(d):
    check(len(d['rows'])==len(d['api_receipts'])==14 and len(d['approvals'])==6,'count')
    check(d['matched']==4 and d['relay']['frames']==114 and d['relay']['exact_field_pattern_hits']==0,'relay')
    reg=d['registry']
    for a in d['approvals']:
        t=a['task']
        pk=reg['staff'][t['user']]['public']
        obj=dict(type='vsec-e59-1',approval_id=t['id'],invoice=t['customer'],fields=t['fields'],agent_label=t['user'],
                 agent_key=digest(bytes.fromhex(pk)),destination_sha256=t['recipient'],not_after=t['expires'],
                 purpose='One synthetic gateway lookup | '+t['job']+' | '+digest(canonical(t)))
        web(pk,a['assertion'],'approve.vsec.test',canonical(obj))
    for i,(r,p) in enumerate(zip(d['rows'],d['api_receipts'])):
        a=receipt(d['api_key'],p)
        doc=r['body']
        request=r['incoming']
        signature(d['source_key'],r['signature'],b'sealed-gateway-source-v1/'+canonical(doc))
        check(doc['request']==digest(canonical(request)),'request digest')
        check(doc['decision']==['fields','signature','signature','signature','ok','replay','limit'][i%7],'decision')
        check(doc['budget']==dict(A=199+int(i>=11),B=199+int(i>=4)),'budget')
        check(a['bytes']==sum(x['size'] for x in doc['reads'])=={4:216,11:104}.get(i,0),'block sizes')
        check(a['status']==('delivered' if i in (4,11) else 'denied'),'result')
        if i not in (4,11):
            check(not doc['delivery'] and not r['recipient'] and all(not x['started'] for x in r['roles'].values()),'refusal')
            continue
        check(a['recipient']==request['task']['recipient'] and a['fields']==request['task']['fields'],'binding')
        for side,role in [('left','A'),('right','B')]:
            key=reg['roles'][role]
            v=request['proof'][side]
            binding=b'VSEC-GW-ROLE-1/'+role.encode()+b'/'+canonical(dict(task=request['task'],sig=request['sig']))
            web(key['credential'],r['roles'][side]['unlock']['assertion'],'roles.vsec.test',binding)
            signature(key['pk'],v['signature'],b'VSEC-sealed-gw-v1/'+binding+b'/'+bytes.fromhex(v['commit']))
    print('Control OK:',d['mode'],'14 source + 14 API receipts, 6 employee and 4 role assertions, 4 role signatures')
def bench(d):
    check('summary' in d,'unfinished benchmark')
    for who,summary in d['summary'].items():
        rows=sorted(x for r in d['series'] if r['client']==who for x in r['ms'])
        check(summary['n']==len(rows) and summary['median_ms']==statistics.median(rows),'median')
        for k in (95,99):check(summary['p%d_ms'%k]==rows[math.ceil(k*len(rows)/100)-1],'percentile')
    print('Benchmark OK:',sum(len(r['ms']) for r in d['series']),'tasks')
def validate(path):
    d=json.loads(path.read_bytes())
    if path.name.startswith('control-'):
        if 'error' in d:print('Recorded failed control',path.name);return
        control(d)
    elif path.name.startswith('bench-'):bench(d)
    elif path.name.startswith('checks-'):
        if not d.get('passed'):print('Recorded failed suite',path.name);return
        t=receipt(d['issuer'],d['receipt'])
        check(t['delivery']==digest(d['envelope'].encode()) and t['bytes']==216,'delivery')
        print('Signed SDK sample OK;',len(d['checks']),'reported checks')
    elif path.name.startswith('scale-'):
        check([s['records'] for s in d]==[512,10000,100000,1000000,6200000],'sizes')
        for s in d:
            check(s['checks']==15 and s['verified']==s['records'] and s['bytes']==s['records']*1024 and s['units']==5*s['records'],'counts')
        print('Scale arithmetic OK')
if __name__=='__main__':
    if sys.argv[1:]==['manifest']:manifest()
    else:
        paths=sorted((BASE/'results').glob('*.json'))
        check(paths,'No results')
        for path in paths:validate(path)
