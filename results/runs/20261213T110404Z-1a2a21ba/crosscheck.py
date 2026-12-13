"""Separate E59 receipt and value check. Does not import or run code from the kit.
Python 3.12 with cryptography, fido2 and DuckDB. Run without -O.
Usage: python -B crosscheck.py MEASUREMENT.zip CUSTOMERS.parquet [SEGMENT_FOLDER]
"""
import base64, hashlib, sys, json, zipfile
from pathlib import Path
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import x25519,ed25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.exceptions import InvalidTag
from fido2.webauthn import AttestedCredentialData
from fido2 import cbor
import duckdb
if not __debug__:raise SystemExit('Do not disable assertions')
def sha(b):return hashlib.sha256(b).digest()
def encode(v):return json.dumps(v,separators=(',',':'),sort_keys=True,allow_nan=False).encode()
def hashed(v):return sha(encode(v)).hex()
def url(b):return base64.urlsafe_b64decode(b+'===')
def filehash(f):
    with open(f,'rb') as stream:return hashlib.file_digest(stream,'sha256').hexdigest()
def derive(k,i):return HKDF(algorithm=hashes.SHA256(),length=32,salt=None,info=i).derive(k)
def verify_web(cred,assertion,rp,binding):
    pk=AttestedCredentialData(bytes.fromhex(cred))
    assert pk.credential_id==url(assertion['rawId']) and pk.public_key[3]==-7
    response=assertion['response']
    data=url(response['authenticatorData'])
    client=url(response['clientDataJSON'])
    parsed=json.loads(client)
    assert parsed['origin']=='https://'+rp and parsed['type']=='webauthn.get' and url(parsed['challenge'])==sha(binding)
    assert data[:32]==sha(rp.encode()) and data[32]&5==5 and not assertion['clientExtensionResults']
    pk.public_key.verify(data+sha(client),url(response['signature']))
    if rp=='roles.vsec.test':
        assert data[32]&128 and cbor.decode(data[37:]).get('hmac-secret')
    return int.from_bytes(data[33:37],'big')
def ed(pk,sig,msg):ed25519.Ed25519PublicKey.from_public_bytes(bytes.fromhex(pk)).verify(bytes.fromhex(sig),msg)
z,parquet=map(Path,sys.argv[1:3])
seg=Path(sys.argv[3]) if len(sys.argv)>3 else None
with zipfile.ZipFile(z) as archive:
    assert archive.namelist()==['measurement.json','SHA256SUMS.txt'] and archive.getinfo('measurement.json').file_size<12_000_000
    body=archive.read('measurement.json')
    assert archive.read('SHA256SUMS.txt').strip()==sha(body).hex().encode()+b'  measurement.json'
    d=json.loads(body)
assert d['commit']=='04badc1f4455b3963ca10a201162c4e4352448e6' and d['mode']=='hardware' and d['status']=='PASS'
assert d['storage']['original_sha256']==filehash(parquet)=='2f756f940ff9ea17e0374d6d1698b0c2878fa565867a206a358365458fa036a7'
with duckdb.connect(':memory:',config={'threads':2}) as con:
    values=con.execute("SELECT naam, telefoon, openstaand_bedrag::DECIMAL(18,2), iban FROM read_parquet(?) WHERE customer_id='00000427'",[str(parquet)]).fetchall()
assert len(values)==1
layout={'naam':(104,168),'telefoon':(272,48),'openstaand_bedrag':(0,48),'iban':(48,56)}
original={f:str(x).encode() for f,x in zip(layout,values[0],strict=True)}
reg=d['registry']
assert len(d['approvals'])==6 and len(d['rows'])==14
for a in d['approvals']:
    t=a['task']
    who=t['user']
    pk=reg['staff'][who]['public']
    task=dict(type='vsec-e59-1',approval_id=t['id'],invoice=t['customer'],fields=t['fields'],agent_label=who,
        agent_key=sha(bytes.fromhex(pk)).hex(),destination_sha256=t['recipient'],not_after=t['expires'],
        purpose='One synthetic gateway lookup | '+t['job']+' | '+hashed(t))
    verify_web(pk,a['assertion'],'approve.vsec.test',encode(task))
checked=[];single_denials=0;exit_gaps=[];ledger=[];matched=[]
for i,row in enumerate(d['rows']):
    req=row['incoming'];rec=row['body'];who='B' if i<7 else 'A'
    ed(d['source_key'],row['signature'],b'sealed-gateway-source-v1/'+encode(rec))
    assert rec['request']==hashed(req)
    assert rec['decision']==['fields','signature','signature','signature','ok','replay','limit'][i%7]
    assert rec['budget']=={'A':199+int(i>=11),'B':199+int(i>=4)}
    ledger.append([who,row['case'],rec['decision'],sum(x['size'] for x in rec['reads'])])
    if i not in (4,11):
        assert not rec['reads'] and not rec['delivery'] and not row['recipient'] and all(not r['started'] for r in row['roles'].values())
        continue
    ap=d['approvals'][1 if i==4 else 4]
    task=req['task']
    assert task==ap['task'] and req['sig']==hashed(ap['assertion']) and task['customer']=='00000427' and task['user']==who
    out=d['disclosures'][who]
    recipient=x25519.X25519PrivateKey.from_private_bytes(bytes.fromhex(out['private_test_key']))
    assert sha(recipient.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)).hex()==task['recipient']
    reply=out['reply']
    assert hashed(reply)==rec['delivery']
    fields=['naam','telefoon'] if i==4 else ['openstaand_bedrag','iban']
    assert task['fields']==fields==[x['field'] for x in rec['reads']] and set(reply['blocks'])==set(fields)
    for side,role in [('left','A'),('right','B')]:
        worker=row['roles'][side];proof=req['proof'][side]
        delta=rec['delivery_ns']-worker['exit_observed_ns']
        assert worker['exit']==0 and delta>0
        exit_gaps.append(delta)
        binding=b'VSEC-GW-ROLE-1/'+role.encode()+b'/'+encode(dict(task=task,sig=req['sig']))
        verify_web(reg['roles'][role]['credential'],worker['unlock']['assertion'],'roles.vsec.test',binding)
        assert hashed(reply['parts'][side])==proof['commit']
        ed(reg['roles'][role]['pk'],proof['signature'],b'VSEC-sealed-gw-v1/'+binding+b'/'+bytes.fromhex(proof['commit']))
    for pos in rec['reads']:
        f=pos['field'];offset,length=layout[f]
        assert pos['offset']==426*1024+offset and pos['size']==length and pos['segment']==1
        block=bytes.fromhex(reply['blocks'][f])
        assert len(block)==length
        if seg:
            with (seg/'segment-01.vsec').open('rb') as s:
                s.seek(426*1024+offset)
                assert s.read(length)==block
        keyname=('vsec-e55-finance-sales-v1.1/'+reg['run']+'/'+f+'/0427').encode()
        def decrypt(k):return AESGCM(derive(k,keyname)).decrypt(block[:12],block[12:],keyname)
        shares=[]
        for side,role in [('left','A'),('right','B')]:
            obj={k:bytes.fromhex(v) for k,v in reply['parts'][side][f].items()}
            assert obj['ad']==encode([role,task,f])
            shared=recipient.exchange(x25519.X25519PublicKey.from_public_bytes(obj['eph']))
            share=AESGCM(derive(shared,b'vsec-release')).decrypt(obj['nonce'],obj['ct'],obj['ad'])
            shares.append(share)
            try:decrypt(share)
            except InvalidTag:single_denials+=1
            else:raise ValueError('Single contribution opened field')
        p=decrypt(bytes(x^y for x,y in zip(*shares,strict=True)))
        n=int.from_bytes(p[:2],'little')
        assert p[2:2+n]==original[f] and not any(p[2+n:])
        matched.append(f)
assert single_denials==8 and len(matched)==4
if seg:
    for no,part in enumerate(d['storage']['parts'],1):
        digest=filehash(seg/f'segment-{no:02}.vsec')
        assert digest==part['sha256']==d['post'][no-1]
        checked.append(digest)
assert all(x['C4']['paths_only'] for x in d['copies'].values())
print(json.dumps(dict(id=d['id'],measurement_sha256=filehash(z),matched_fields=matched,one_share_refusals=single_denials,
    source_receipts=len(ledger),employee_signatures=len(d['approvals']),role_assertions_with_hmac_secret_and_commitments=len(exit_gaps),
    reported_exit_to_delivery_ns=exit_gaps,logical_decisions=ledger,segment_sha256=checked),indent=2))