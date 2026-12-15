import os,time,json,secrets
from types import SimpleNamespace
import eenmalig_rol as w
import ontvangst_rol as o
from ontvangst_rol import verify,digest,roleproof
from processen import rk,canon,utc,send,Signer,sha,MLDSA65PublicKey,require
def registry(root):return json.loads((root/'registration.json').read_bytes())
def valid_input(cfg,t):
    b=verify(cfg['agent'],t['request'])
    if not t['approval']:return 'no-approval'
    if b['agent']!=cfg['agent'] or b['dest']!=cfg['dest']:return 'destination'
    if b['field']!='status' or b['invoice']!=427:return 'scope'
    o.check_task(cfg,t)
    if t['approval']['record']['purpose']!=o.purpose(cfg,t['request'],t['pubs']):return 'binding'
    return None
def make_gate(cfg,t,r,key,store):
    dest=bytes.fromhex(cfg['dest'])
    rk.cosign.SCOPE['Grok']=['R001','R002']
    host=rk.cosign.Host('VSEC_VLM_COSIGN',r,store,key,rk.gate.CONTRACT)
    gate=rk.e34.ApprovalHost(host,SimpleNamespace(registry={cfg['agent']:('Grok',dest)}),bytes.fromhex(cfg['approver']),rk.e34hw_clock())
    require(gate.take(t['approval']['record'],t['approval']['assertion'])[0],'approval')
    req=dict(subject='Grok',region='R001',unit=427,version=rk.gate.MANIFEST_VERSION,not_after=rk.gate.NOW+60,nonce=w.session_nonce(t))
    return gate,req,dest
def check_command(cfg,t,r,m,step,link,dec):
    b=verify(cfg['authority'],m)
    require(b['task']==digest(t) and b['at']==step and b['role']==r and b['link']==digest(link),'binding')
    require(b['approval']==t['approval']['record']['approval_id'] and b['dest']==cfg['dest'],'approval')
    other='B' if r=='A' else 'A'
    require(dec.hex()==b['peer']['decision'],'different')
    MLDSA65PublicKey.from_public_bytes(bytes.fromhex(t['pubs'][other])).verify(bytes.fromhex(b['peer']['sig']),dec)
    return b['action']
def cas(directory,aid,nonce,binding):
    db=w.db(directory)
    try:
        with db:
            n=db.execute("UPDATE used SET phase='consumed' WHERE id=? AND nonce=? AND binding=? AND phase='reserved'",(aid,nonce,binding)).rowcount
            require(n==1,'one claim')
    finally:db.close()
def helper(root,r):
    cfg=registry(root)
    pid=os.getpid()
    helper_key=o.Ed25519PrivateKey.generate()
    issued=o.public(helper_key)
    send(dict(public=issued,pid=pid))
    data=o.reader()(5)
    t=data['task']
    grant=t['approval']['record']
    require(not valid_input(cfg,t),'scope')
    who=t['pubs'][r]
    ready=roleproof(who,data['ready'])
    require(ready['role']==r and ready['stage']=='prepare' and ready['task']==digest(t),'ready')
    permit=roleproof(who,data['permit'])
    require(permit==dict(stage='internal',role=r,helper=issued,task=digest(t),ready=digest(data['ready']),before=digest(data['before'])),'internal')
    dec=bytes.fromhex(ready['decision'])
    MLDSA65PublicKey.from_public_bytes(bytes.fromhex(who)).verify(bytes.fromhex(ready['sig']),dec)
    require(check_command(cfg,t,r,data['before'],'before',data['ready'],dec)=='allow','control')
    other='B' if r=='A' else 'A'
    keys=Signer(r)
    keys.pk[other]=MLDSA65PublicKey.from_public_bytes(bytes.fromhex(t['pubs'][other]))
    store=w.Deferred(r,root/r,cfg['store'])
    gate,req,dest=make_gate(cfg,t,r,keys,store)
    proposal,_=gate.prepare(req,dest)
    require(proposal==dec and gate.verify(req,dest)[0],'inner approval')
    cas(root/r,grant['approval_id'],t['request']['body']['nonce'],req['nonce'])
    require(ready['start_ns']<=time.monotonic_ns()<ready['start_ns']+300000000000 and time.time()<grant['not_after'],'late')
    name,raw=gate.release(req,dest,dec,bytes.fromhex(data['before']['body']['peer']['sig']))
    require(store.evidence['credential_hash']==cfg['roles'][r],'credential binding')
    env={k:v.hex() for k,v in raw.items()}
    require(name==rk.TARGET and store.unwrapped==1 and env['ad']==w.decision_ad(dec.hex()),'envelope')
    evidence=dict(role=r,pid=pid,permit=digest(data['permit']),decision_hash=sha(dec),envelope_hash=digest(env),
                  binding=req['nonce'],unwrapped=store.unwrapped,webauthn=store.evidence,claimed=True,at_ns=time.monotonic_ns())
    send(dict(proof=o.signed(helper_key,evidence),envelope=env))
def control(root,r,launch):
    cfg=registry(root)
    directory=root/r
    key=Signer(r)
    pk=key.pk[r].public_bytes_raw().hex()
    pid=os.getpid()
    get=o.reader()
    send(dict(pid=pid,public=pk))
    t=get(600)
    peer='B' if r=='A' else 'A'
    require(t and t['pubs'][r]==pk and t['pubs'][peer]!=pk,'identity')
    key.pk[peer]=MLDSA65PublicKey.from_public_bytes(bytes.fromhex(t['pubs'][peer]))
    def sign(ev):return dict(event=ev,signature=key.sign(r,canon(ev)).hex())
    def emit(stage,reason,reference,**kw):
        ev=dict(role=r,stage=stage,pid=pid,reason=reason,task=digest(t),input_hash=digest(reference),utc=utc(),**kw)
        m=sign(ev)
        send(m)
        return m
    refusal=valid_input(cfg,t)
    if refusal:return emit('end',refusal,t)
    aid=t['approval']['record']['approval_id']
    nonce=t['request']['body']['nonce']
    if not w.fresh(directory,aid,nonce):return emit('end','spent',t)
    gate,req,dest=make_gate(cfg,t,r,key,None)
    if not w.reserve(directory,aid,nonce,req['nonce']):return emit('end','spent',t)
    start=time.monotonic_ns()
    ttl=300000000000
    def elapsed():return time.monotonic_ns()-start
    def wait():return get(max(0,(ttl-elapsed())/1e9))
    dec,sig=gate.prepare(req,dest)
    ready=emit('prepare','reserved',t,decision=dec.hex(),sig=sig.hex(),start_ns=start,ttl_ns=ttl,challenge=secrets.token_hex(32))
    first=wait()
    if not first or check_command(cfg,t,r,first,'before',ready,dec)!='allow' or elapsed()>=ttl or not gate.verify(req,dest)[0]:
        w.mark(directory,aid,req['nonce'],'denied')
        return emit('end','before-denied',first)
    proc=launch('key'+r,root)
    intro=proc.take()
    permit=sign(dict(stage='internal',role=r,helper=intro['public'],task=digest(t),ready=digest(ready),before=digest(first)))
    proc.give(dict(task=t,permit=permit,ready=ready,before=first))
    try:
        result=proc.take()
        exit_info=proc.exit()
    finally:proc.close()
    ended=time.monotonic_ns()
    proof=verify(intro['public'],result['proof'])
    env=result['envelope']
    require(proof['pid']==intro['pid']==exit_info['pid'] and proof['envelope_hash']==digest(env) and proof['permit']==digest(permit),'helper identity')
    require(proof['decision_hash']==sha(dec) and proof['role']==r and proof['binding']==req['nonce'] and env['ad']==w.decision_ad(dec.hex()),'payload')
    def state():
        db=w.db(directory)
        try:
            v=db.execute('SELECT id,nonce,binding,phase FROM used WHERE id=?',(aid,)).fetchone()
            require(v==(aid,nonce,req['nonce'],'consumed'),'claimed')
            return list(v)
        finally:db.close()
    packed=emit('packed','waiting',first,challenge=secrets.token_hex(32),envelope_hash=digest(env),decision_hash=sha(dec),state=state(),
                permit=permit,proof=result['proof'],helper_exit=exit_info,helper_done_ns=ended,wait_remaining_ns=max(0,ttl-elapsed()))
    last=wait()
    why='missing'
    if last:
        action=check_command(cfg,t,r,last,'after',packed,dec)
        if action=='revoke':gate.revoke(aid)
        why='revoked' if not gate.verify(req,dest)[0] else ('released' if action=='allow' else 'denied')
    extra=dict(decision_hash=sha(dec),state=state(),destination=sha(dest),revoked=aid in gate.revoked)
    ns=elapsed()
    if last and (ns>=ttl or time.time()>=t['approval']['record']['not_after']):why='expired'
    if why=='released':extra.update(envelope=env,envelope_hash=digest(env))
    emit('end',why,last,elapsed_ns=ns,**extra)
