"""Verify the synthetic disclosures without trusting the ZIP as executable code."""
import os,hashlib,hmac,base64,json
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey,X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import serialization
from helpdesk import check,canon,sha,DOMAIN
import store

def encode(parts):
    return [{k:{name:value.hex() for name,value in env.items()} for k,env in item.items()} for item in parts]

def kdf(material,info):
    extract=hmac.digest(bytes(32),material,'sha256')
    return hmac.digest(extract,info+b'\x01','sha256')

def expected(kind,path):
    if kind=='telnova-v0.4':
        import duckdb
        check(path and store.digest(Path(path))==store.ORIGINAL,'supply the hash-pinned v0.4 table')
        with duckdb.connect(':memory:',config={'threads':2,'max_temp_directory_size':'0B','autoinstall_known_extensions':'false','autoload_known_extensions':'false'}) as db:
            db.execute('set enable_progress_bar=false')
            db.execute('load parquet')
            row=db.execute("select openstaand_bedrag::decimal(18,2),iban,naam,telefoon from read_parquet(?) where customer_id='00000427'",[str(path)]).fetchall()
        check(len(row)==1,'source customer')
        return dict(zip(store.ACTIVE,[str(x).encode() for x in row[0]],strict=True))
    return dict(zip(store.ACTIVE,[b'427.00',b'TEST-IBAN-00000427',b'Test Customer 00000427',b'NO-CALL-00000427']))

def verify(data,path,segments=None):
    a=data['storage']
    source=expected(a['input'],path)
    if segments:
        for i,p in enumerate(a['parts']):
            check(store.digest(Path(segments)/('segment-%02d.vsec'%(i+1)))==p['sha256'],'segment hash')
    receipts=data['receipts']
    check(set(receipts)==set('AB'),'recipients')
    for who in 'AB':
        receipt=receipts[who]
        task=next(p['task'] for p in data['proofs'] if p['task']['approval_id']==receipt['approval'])
        check(task['type']==DOMAIN and task['agent_label']==who and task['invoice']=='00000427','task')
        fields=['openstaand_bedrag','iban'] if who=='A' else ['naam','telefoon']
        check(task['fields']==fields and set(receipt['blocks'])==set(fields),'field scope')
        key=X25519PrivateKey.from_private_bytes(bytes.fromhex(receipt['private_test_key']))
        dest=key.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
        check(sha(dest)==task['destination_sha256'],'recipient')
        check(len(receipt['parts'])==2 and all(set(x)==set(fields) for x in receipt['parts']),'two roles')
        count=0
        for f in fields:
            item=receipt['blocks'][f]
            name=DOMAIN+'/'+data['store']+'/'+f+'/0427'
            j=store.ACTIVE.index(f)
            offset=426*1024+sum(store.WIDTH[:j])
            block=bytes.fromhex(item['block'])
            check(item['segment']=='segment-01.vsec' and item['offset']==offset and item['unit']==name and len(block)==store.WIDTH[j],'location')
            if segments:
                with (Path(segments)/'segment-01.vsec').open('rb') as seg:
                    seg.seek(offset)
                    check(seg.read(len(block))==block,'block mismatch')
            shares=[]
            for role,parts in zip('AB',receipt['parts'],strict=True):
                env={k:bytes.fromhex(v) for k,v in parts[f].items()}
                check(set(env)=={'ad','ct','nonce','eph'} and env['ad']==canon([role,task,f]),'role/approval/field binding')
                shared=key.exchange(X25519PublicKey.from_public_bytes(env['eph']))
                share=AESGCM(kdf(shared,b'vsec-release')).decrypt(env['nonce'],env['ct'],env['ad'])
                check(len(share)==32,'share size')
                shares.append(share)
            mixed=bytes(x^y for x,y in zip(*shares,strict=True))
            field_key=kdf(mixed,name.encode())
            raw=AESGCM(field_key).decrypt(block[:12],block[12:],name.encode())
            check(store.value(raw)==source[f],'reconstructed value differs from input')
            count+=len(source[f])
        result=[r for r in data['rows'] if r['user']==who and r['reason']=='released']
        check(len(result)==1 and result[0]['approval']==receipt['approval'] and result[0]['plaintext_bytes']==count,'release match')
    return 4
