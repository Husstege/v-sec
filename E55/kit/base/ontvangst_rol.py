import os,sys,time,json,secrets,uuid,queue,threading
from types import SimpleNamespace
import eenmalig_rol as w
import eenmalig_client as c
from processen import rk,canon,sha,utc,send,Signer,MLDSA65PublicKey,Ed25519PublicKey,Ed25519PrivateKey,require
def digest(x):return sha(canon(x))
def public(k):return k.public_key().public_bytes_raw().hex()
def signed(k,x):return dict(body=x,sig=k.sign(canon(x)).hex())
def verify(p,m):
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(p)).verify(bytes.fromhex(m['sig']),canon(m['body']))
    return m['body']
def roleproof(pub,m):
    MLDSA65PublicKey.from_public_bytes(bytes.fromhex(pub)).verify(bytes.fromhex(m['signature']),canon(m['event']))
    return m['event']
def purpose(cfg,msg,pubs):
    return 'Monthly payment status report | single use | '+cfg['mode']+' | '+digest(dict(store=cfg['store'],request=msg,workers=pubs,receipt=cfg['receipt'],authority=cfg['authority'],run=cfg['run'],roles=cfg['roles']))
def check_task(cfg,t):
    b=verify(cfg['agent'],t['request'])
    require(b==dict(agent=cfg['agent'],dest=cfg['dest'],invoice=427,field='status',nonce=b['nonce']),'request')
    rec=t['approval']['record']
    require(rec['type']=='vsec-approval/v1' and rec['invoice']==427 and rec['fields']==['status'] and rec['agent_label']=='Grok'
        and rec['agent_key']==cfg['agent'] and rec['destination_sha256']==sha(bytes.fromhex(cfg['dest'])),'record')
    return rec
def reader():
    q=queue.Queue(4)
    def feed():
        data=b''
        for _ in range(3):
            while b'\n' not in data:
                buf=os.read(0,8192)
                if not buf or len(data)>262144:return q.put(None)
                data+=buf
            s,data=data.split(b'\n',1)
            q.put(json.loads(s))
    threading.Thread(target=feed,daemon=True).start()
    def get(timeout):
        try:return q.get(timeout=timeout)
        except queue.Empty:return None
    return get
def recipient(root):
    sk=Ed25519PrivateKey.generate()
    recipient_key=c.X25519PrivateKey.generate()
    dest=sha(rk.wire.public_der(recipient_key))
    send(dict(pid=os.getpid(),public=public(sk),destination=dest,der=rk.wire.public_der(recipient_key).hex()))
    packet=json.loads(input())
    cfg=json.loads((root/'registration.json').read_bytes())
    require(public(sk)==cfg['receipt'],'receipt key')
    t=packet['task']
    rec=check_task(cfg,t)
    require(rec['purpose']==purpose(cfg,t['request'],t['pubs']) and rec['destination_sha256']==dest,'intent')
    require(rk.e34.ApprovalVerifier(bytes.fromhex(cfg['approver'])).check(rec,t['approval']['assertion'])[0],'approval')
    decisions={}
    for r in w.ROLES:
        p=t['pubs'][r]
        ready=roleproof(p,packet['ready'][r])
        require(ready['role']==r and ready['stage']=='prepare' and ready['task']==digest(t),'ready')
        d=bytes.fromhex(ready['decision'])
        MLDSA65PublicKey.from_public_bytes(bytes.fromhex(p)).verify(bytes.fromhex(ready['sig']),d)
        decisions[r]=d
    require(decisions['A']==decisions['B'],'cosign')
    dec=json.loads(d)
    require(dec['nonce']==w.session_nonce(t) and dec['args']==dict(region='R001',unit=427,count=1)
        and dec['destination_sha256']==dest and dec['requester']=='Grok' and dec['source_version']==3,'decision')
    parts={}
    received={}
    for r,out in packet['deliver'].items():
        ev=roleproof(t['pubs'][r],out)
        require(ev['role']==r and ev['stage']=='end' and ev['reason']=='released' and ev['task']==digest(t),'bound')
        env=ev['envelope']
        require(ev['destination']==dest and ev['decision_hash']==sha(d) and ev['envelope_hash']==digest(env) and env['ad']==w.decision_ad(d.hex()),'envelope')
        require(ev['state']==[rec['approval_id'],t['request']['body']['nonce'],w.session_nonce(t),'consumed'],'spent')
        parts[r]=c.unwrap(recipient_key,env)
        require(len(parts[r])==32,'unwrap')
        received[r]=dict(envelope=digest(env),event=digest(out))
    reading=dict(read_refs=0,read_packs=0,row_digest=None)
    if set(parts)==set(w.ROLES):
        reading=c.openrows(rk.TARGET,rk.unit.xor(parts['A'],parts['B']),root,cfg['store'],True)
    send(signed(sk,dict(protocol='S8-receipt-v1',task=digest(t),destination=dest,received=received,reading=reading,pid=os.getpid(),utc=utc())))
