"""Recompute the four synthetic receipts without importing the kit code.
Usage: python -I check_receipts.py <measurement.zip> <v04.parquet> [<data directory>]
Requires cryptography, fido2, duckdb. Prints counts only. No private role input.
"""
from pathlib import Path
import sys,hashlib,hmac,zipfile,base64,json
from cryptography.hazmat.primitives import serialization,hashes
from cryptography.hazmat.primitives.asymmetric import x25519,ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from fido2.webauthn import AttestedCredentialData
import duckdb

def require(test):
    if not test:raise ValueError("invalid evidence")
def digest(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def H(b):return hashlib.sha256(b).digest()
def b64(s):return base64.urlsafe_b64decode(s+'='*(-len(s)%4))
def wire(obj):return json.dumps(obj,ensure_ascii=False,sort_keys=True,separators=(',',':')).encode()
def derive(data,info):return HKDF(algorithm=hashes.SHA256(),length=32,salt=None,info=info).derive(data)
def run(path,table,segments=None):
    require(digest(table)=='2f756f940ff9ea17e0374d6d1698b0c2878fa565867a206a358365458fa036a7')
    require(path.stat().st_size<2000000)
    with zipfile.ZipFile(path) as z:
        require(sorted(z.namelist())==['SHA256SUMS.txt','measurement.json'] and max(p.file_size for p in z.infolist())<1000000)
        raw=z.read('measurement.json')
        require(z.read('SHA256SUMS.txt').split()==[H(raw).hex().encode(),b'measurement.json'])
    report=json.loads(raw)
    require(report['passed'] is True and report['storage']['input']=='telnova-v0.4' and report['storage']['original_sha256']==digest(table))
    require(raw==wire(report)+b'\n')
    with duckdb.connect(':memory:',config={'threads':2}) as c:
        c.execute('set enable_progress_bar=false')
        records=c.execute("select openstaand_bedrag,iban,naam,telefoon from read_parquet(?) where customer_id='00000427'",[str(table)]).fetchall()
    require(len(records)==1)
    data=records[0]
    fields={'openstaand_bedrag':(0,48,format(data[0],'.2f')),'iban':(48,56,data[1]),'naam':(104,168,data[2]),'telefoon':(272,48,data[3])}
    if segments:
        parts=report['storage']['parts']
        require(len(parts)==4)
        for j,item in enumerate(parts):
            file=segments/('segment-%02d.vsec'%(j+1))
            require(file.stat().st_size==1587200000 and digest(file)==item['sha256'])
    require(len(report['proofs'])==6 and len(report['receipts'])==2)
    signatures=shares=opened=0
    for emp,permitted in [('A',['openstaand_bedrag','iban']),('B',['naam','telefoon'])]:
        identity=report['credentials'][emp]
        public=bytes.fromhex(identity['public'])
        creds=AttestedCredentialData(public)
        cose=creds.public_key
        require(cose[3]==-7 and cose[-1]==1)
        verifykey=ec.EllipticCurvePublicNumbers(int.from_bytes(cose[-2],'big'),int.from_bytes(cose[-3],'big'),ec.SECP256R1()).public_key()
        output=report['receipts'][emp]
        receiver=x25519.X25519PrivateKey.from_private_bytes(bytes.fromhex(output['private_test_key']))
        dest=H(receiver.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)).hex()
        require(dest==identity['destination'])
        tasks={}
        high=identity['registration_counter']
        for proof in report['proofs']:
            t=proof['task']
            if t['agent_label']!=emp:continue
            assertion=proof['assertion']
            require(b64(assertion['rawId'])==creds.credential_id)
            resp=assertion['response']
            cd=b64(resp['clientDataJSON'])
            client=json.loads(cd)
            auth=b64(resp['authenticatorData'])
            require(client['type']=='webauthn.get' and client['origin']=='https://approve.vsec.test')
            require(b64(client['challenge'])==H(wire(t)) and auth[:32]==H(b'approve.vsec.test') and auth[32]&5==5)
            cnt=int.from_bytes(auth[33:37],'big')
            require(cnt>high)
            high=cnt
            verifykey.verify(b64(resp['signature']),auth+H(cd),ec.ECDSA(hashes.SHA256()))
            require(t['agent_key']==H(public).hex() and t['invoice']=='00000427' and t['destination_sha256']==dest)
            require(t['purpose'].split('/')[:3]==[report['store'],report['day'],'Financien' if emp=='A' else 'Sales'])
            require(t['type']=='vsec-e55-finance-sales-v1.1')
            tasks[t['approval_id']]=t
            signatures+=1
        require(len(tasks)==3 and len(output['parts'])==2 and set(output['blocks'])==set(permitted))
        t=tasks[output['approval']]
        require(t['fields']==permitted)
        for field in permitted:
            offset,length,value=fields[field]
            record=output['blocks'][field]
            cipher=bytes.fromhex(record['block'])
            require(record['offset']==426*1024+offset and len(cipher)==length)
            if segments:
                with (segments/'segment-01.vsec').open('rb') as f:
                    f.seek(426*1024+offset)
                    require(f.read(length)==cipher)
            acc=0
            for role,wrapped in zip('AB',output['parts'],strict=True):
                w={k:bytes.fromhex(v) for k,v in wrapped[field].items()}
                require(w['ad']==wire([role,t,field]))
                secret=receiver.exchange(x25519.X25519PublicKey.from_public_bytes(w['eph']))
                piece=AESGCM(derive(secret,b'vsec-release')).decrypt(w['nonce'],w['ct'],w['ad'])
                require(len(piece)==32)
                acc ^= int.from_bytes(piece,'big')
                shares+=1
            name=f"vsec-e55-finance-sales-v1.1/{report['store']}/{field}/0427".encode()
            require(record['unit'].encode()==name)
            raw=AESGCM(derive(acc.to_bytes(32,'big'),name)).decrypt(cipher[:12],cipher[12:],name)
            expected=value.encode()
            require(raw==len(expected).to_bytes(2,'little')+expected+bytes(length-30-len(expected)))
            opened+=1
    require((signatures,shares,opened)==(6,8,4))
    return {'zip_sha256':digest(path),'signatures':signatures,'contributions':shares,'values_match':opened,
            'segment_hashes_checked':4 if segments else 0,'offsets_checked_against_files':opened if segments else 0}
if __name__=='__main__':print(json.dumps(run(*map(Path,sys.argv[1:])),indent=2))
