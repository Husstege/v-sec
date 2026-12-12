import sys,json,hashlib,time,secrets,uuid,subprocess,tempfile,datetime as dt
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag
import processen as p
from processen import canon,sha,require,rk,utc,send,work,tool,media,Ed25519PrivateKey,MLDSA65PublicKey,X25519PrivateKey
here=Path(__file__).resolve()
# Route only this test's child processes to this file.

VERSION=rk.gate.MANIFEST_VERSION
FIELDS=rk.vsec_broker.FIELDS
WRITERS={f'Invoer-{n}':n for n in range(427,459)}
def get():return json.loads(sys.stdin.readline())
def hbytes(b):return hashlib.sha256(b).digest()
def original(root):
    return sha(canon({f.relative_to(root).as_posix():sha(f.read_bytes()) for f in root.rglob('*') if f.is_file()}))
def readpack(folder,ctx):
    r=subprocess.run(['dotnet',str(tool),'read-pack',str(folder)],input=ctx.hex()+'\n',capture_output=True,text=True,timeout=60)
    require(r.returncode==0,'read-pack')
    rows=json.loads(r.stdout)
    require(len(rows)==1,'row count')
    return rows[0]
def addr(root,ad,material):
    return root/'refs'/rk.gate.hkdf(material,b'pilot-address-v1\0'+ad).hex()
def links(material,store,name):
    ad=canon(dict(store=store,version=VERSION,unit=name))
    return ad,rk.gate.hkdf(material,b'pilot-reference-v1\0'+ad),rk.wire.kdf(material,name.encode())[:28]
def seal(plain,key,ad):
    nonce=secrets.token_bytes(12)
    return nonce+AESGCM(key).encrypt(nonce,canon(plain),ad)
def unseal(data,key,ad):
    return json.loads(AESGCM(key).decrypt(data[:12],data[12:],ad))
def guard(folder,digest):
    require(original(folder)==digest,'pack hash')
def openrows(name,material,root,store,checkall):
    ad,key,ctx=links(material,store,name)
    ref=addr(root,ad,material)
    data=ref.read_bytes()
    plain=unseal(data,key,ad)
    folder=root/'lab'/plain['folder']
    require(folder.resolve().parent==(root/'lab').resolve(),'pack directory')
    guard(folder,plain['hash'])
    values=readpack(folder,ctx)
    report=dict(read_refs=1,hash_checks=1,read_packs=1,pack_size=sum(f.stat().st_size for f in folder.rglob('*') if f.is_file()),
                link_size=len(data),row_digest=sha(canon([int(values['invoice']),values['field'],values['value']])))
    if checkall:
        refs=list((root/'refs').iterdir())
        packs=list((root/'lab').iterdir())
        found=[]
        for item in refs:
            try:unseal(item.read_bytes(),key,ad)
            except InvalidTag:continue
            found.append(item)
        require(len(refs)==len(packs)==96 and found==[ref],'link scope')
        opened=rk.unit.count_open(tool,root/'lab',[ctx])
        require(opened==[[folder.name]],'pack scope')
        for change in (dict(version=VERSION+1),dict(store='ff'*16)):
            alt=canon({**json.loads(ad),**change})
            require(not addr(root,alt,material).exists(),'other address')
            try:unseal(data,key,alt)
            except InvalidTag:continue
            raise ValueError('other binding')
        try:guard(folder,'00'*32)
        except ValueError as ex:require(str(ex)=='pack hash','guard error')
        else:raise ValueError('hash not checked')
        report.update(scope=dict(refs=len(refs),opened_refs=len(found),packs=len(packs),opened_packs=len(opened[0]),
                                 same_target=True,changed_store_rejected=True,changed_version_rejected=True,wrong_hash_rejected=True))
    return report
