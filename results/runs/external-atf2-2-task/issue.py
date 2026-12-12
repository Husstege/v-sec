"""Synthetic operator. Run first and second phases separately, outside the requesting SDK."""
import base64, hashlib, json, sys, time, zipfile
from pathlib import Path
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode()
def digest(data):
    return hashlib.sha256(data).hexdigest()
def public(name):
    return ser.load_pem_private_key(Path('private',name+'.pem').read_bytes(),None).public_key()
def issue(task, recipient, field='status', lifetime=3600, subject=None, jkt=None):
    with zipfile.ZipFile(Path('..',field+'.tdf')) as archive:
        obj=json.loads(archive.read('0.manifest.json'))['encryptionInformation']
    policy=base64.b64decode(obj['policy'])
    expected='https://invoice427.test/attr/field/value/'+field
    assert [a['attribute'] for a in json.loads(policy)['body']['dataAttributes']]==[expected]
    grant=dict(Version='invoice-task/v1',Task=task,Invoice=427,Field=field,
        Subject=subject or actor,AgentJKT=jkt or thumb,
        Recipient=digest(public(recipient).public_bytes(ser.Encoding.DER,ser.PublicFormat.SubjectPublicKeyInfo)),
        PolicyHash=digest(policy),WrappedKeyHash=digest(base64.b64decode(obj['keyAccess'][0]['wrappedKey'])),
        Expires=int(time.time())+lifetime)
    payload=json.dumps(grant,sort_keys=True,separators=(',',':')).encode()
    return {'X-Task-ID':task,'X-Task-Grant':b64(payload),'X-Task-Signature':b64(signer.sign(payload))}
def save(name,envelope):
    with Path('evidence',name+'.json').open('x') as out:
        json.dump(envelope,out)

actor=json.loads(Path('../evidence/kas-audit.jsonl').read_text().splitlines()[0])['audit']['actor']['id']
ec=public('dpop').public_numbers()
jwk=dict(crv='P-256',kty='EC',x=b64(ec.x.to_bytes(32,'big')),y=b64(ec.y.to_bytes(32,'big')))
thumb=b64(hashlib.sha256(json.dumps(jwk,sort_keys=True,separators=(',',':')).encode()).digest())
keyfile=Path('private/issuer')
if sys.argv[1]=='first':
    signer=Ed25519PrivateKey.generate()
    with keyfile.open('xb') as f: f.write(signer.private_bytes(ser.Encoding.Raw,ser.PrivateFormat.Raw,ser.NoEncryption()))
    Path('evidence/trusted-public.hex').write_text(signer.public_key().public_bytes(ser.Encoding.Raw,ser.PublicFormat.Raw).hex())
    a=issue('task-A','A');save('A',a)
    save('wrong-task',dict(a,**{'X-Task-ID':'task-B'}))
    b=dict(a)
    payload=json.loads(base64.urlsafe_b64decode(b['X-Task-Grant']+'==='))
    payload['Recipient']=digest(public('B').public_bytes(ser.Encoding.DER,ser.PublicFormat.SubjectPublicKeyInfo))
    b['X-Task-Grant']=b64(json.dumps(payload,sort_keys=True,separators=(',',':')).encode())
    save('altered',b)
    save('expired',issue('expired-A','A',lifetime=-1))
    save('other-agent',issue('other-agent','A',jkt='different-key'))
    save('amount',issue('amount-A','A','amount'))
elif sys.argv[1]=='second':
    signer=Ed25519PrivateKey.from_private_bytes(keyfile.read_bytes())
    save('B',issue('task-B','B'))
else:
    raise ValueError('unknown phase')
