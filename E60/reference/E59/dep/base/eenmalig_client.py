import secrets,uuid,json,os,tempfile
from pathlib import Path
from processen import rk,canon,sha,send,require,MLDSA65PublicKey,Ed25519PrivateKey,X25519PrivateKey,utc
ROLES="AB"
from verwijzingen import links,addr,seal,original,openrows
from vaste_lengte import fixed,make
def unwrap(sk,env):
    return rk.gate.unwrap(sk,{k:bytes.fromhex(v) for k,v in env.items()})
def writer(root):
    sk=X25519PrivateKey.generate()
    public=rk.wire.public_der(sk).hex()
    send(dict(pid=os.getpid(),public=public))
    data=json.loads(input())
    store=data['store']
    all_env={}
    for role in ROLES:
        packet=data[role]['packet']
        MLDSA65PublicKey.from_public_bytes(bytes.fromhex(data[role]['public'])).verify(bytes.fromhex(data[role]['sig']),canon(packet))
        require((role,public,store)==(packet['role'],packet['writer'],packet['store']),'ingest binding')
        all_env[role]=packet['contributions']
    (root/'refs').mkdir()
    (root/'lab').mkdir()
    digests=[]
    with tempfile.TemporaryDirectory(prefix='synthetic-writer-') as tmp:
        f=Path(tmp)/'source.csv'
        for c in data['cells']:
            name=rk.gate.unit_name(rk.vsec_broker.FIELDS[c['field']],c['invoice'])
            parts=[]
            for role in ROLES:
                env=all_env[role][name]
                require(env['ad']==canon([store,name,role,'ingest']).hex(),'ingest AD')
                parts.append(unwrap(sk,env))
            material=rk.unit.xor(*parts)
            ad,key,ctx=links(material,store,name)
            folder=root/'lab'/('vsec_'+secrets.token_hex(8))
            raw=('invoice,field,value\r\n%d,%s,%s\r\n'%(c['invoice'],c['field'],c['value'])).encode()
            f.write_bytes(fixed(raw))
            sizes,row=make(f,folder,ctx)
            require(sizes['total']==2686,'pack size')
            digests.append(sha(canon([int(row['invoice']),row['field'],row['value']])))
            with addr(root,ad,material).open('xb') as fd:fd.write(seal(dict(folder=folder.name,hash=original(folder)),key,ad))
    send(dict(count=len(digests),digest=sha(canon(digests))))
