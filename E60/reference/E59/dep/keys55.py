"""Short-lived role operations. Software devices exist only in the simulation's RAM."""
import sys,os,time,secrets,hashlib,copy,json,uuid,multiprocessing as mp,base64
from pathlib import Path
from dataclasses import replace
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag
from fido2.webauthn import AttestedCredentialData
from helpdesk import rk,gate,hw,canon,check,sha,unit,derive
from sleutels import Mock
import store

def invoke(fn,*args,forward=None):
    parent,child=mp.get_context('spawn').Pipe()
    proc=mp.get_context('spawn').Process(target=dispatch,args=(child,fn,args))
    proc.start()
    child.close()
    try:
        while True:
            check(parent.poll(2400),'worker timeout')
            msg,result=parent.recv()
            if msg=='prompt':
                if forward is not None:
                    ask(forward,True,result)
                else:
                    print('\n'+result,flush=True)
                    input('Press Enter when ready. ')
                parent.send(True)
                continue
            proc.join(20)
            check(proc.exitcode==0 and msg=='ok','worker failed: '+str(result)[:120] if msg!='ok' else 'worker did not exit')
            return result,{'pid':proc.pid,'exit':proc.exitcode}
    finally:
        parent.close()
        if proc.is_alive():proc.terminate();proc.join()

def dispatch(channel,fn,args):
    try:
        data=fn(channel,*args)
        channel.send(('ok',data))
    except BaseException as e:
        channel.send(('error',type(e).__name__+(' '+str(e)[:90] if type(e)==RuntimeError else '')))
    finally:channel.close()

def ask(ch,live,text):
    if live:
        ch.send(('prompt',text))
        check(ch.recv() is True,'cancelled')

def devices(live):
    if live:return dict.fromkeys('AB')
    return {r:(ec.generate_private_key(ec.SECP256R1()).private_numbers().private_value,secrets.token_bytes(32),secrets.token_bytes(32)) for r in 'AB'}

def client(live,device):
    check(live==(sys.argv[1]=='hardware') and (device is None)==live,'device mode')
    if live:return rk.roles_client()
    check(sys.argv[1]=='simulation','software disabled')
    obj=Mock.__new__(Mock)
    obj.auth=rk.SoftwareAuthenticator(rk.ROLES_RP,rk.ROLES_ORIGIN,'ES256')
    obj.auth.key=ec.derive_private_key(device[0],ec.SECP256R1())
    obj.auth.credential_id=device[1]
    obj.seed=device[2]
    return obj

def obtain(ch,r,live,device,public=None,salt=None,exclude=None,stage=''):
    from experiments.datalense_context.hardware import prf_output
    c=client(live,device)
    s=rk.roles_server()
    log={}
    if public is None:
        ask(ch,live,f'Insert only {r}. Register role {r}, then confirm its PRF request. Keep {r} connected for both.')
        opts,state=s.register_begin(hw.PublicKeyCredentialUserEntity(id=uuid.uuid4().bytes,name='E55-role-'+r),
            credentials=[exclude] if exclude else None,resident_key_requirement=hw.ResidentKeyRequirement.DISCOURAGED,
            user_verification=hw.UV,authenticator_attachment=hw.AuthenticatorAttachment.CROSS_PLATFORM)
        request=replace(opts.public_key,hints=hw.HINT,extensions={'prf':{'eval':{'first':os.urandom(32)}}})
        reply=c.make_credential(request)
        ad=s.register_complete(state,reply)
        cred=ad.credential_data
        check(prf_output(reply)[0] is True and cred is not None and cred.public_key[3]==-7 and int(ad.flags)&5==5 and reply.raw_id==cred.credential_id,'role registration')
        log.update(registration_flags=int(ad.flags),registration_counter=ad.counter)
    else:
        ask(ch,live,f'{stage}. Insert ONLY key {r}. Unlock role {r} once.')
        cred=AttestedCredentialData(bytes.fromhex(public))
    opts,state=s.authenticate_begin([cred],user_verification=hw.UV)
    req=replace(opts.public_key,hints=hw.HINT,extensions={'prf':{'eval':{'first':salt}}})
    reply=c.get_assertion(req).get_response(0)
    s.authenticate_complete(state,[cred],reply)
    ad=reply.response.authenticator_data
    secret=prf_output(reply)[1]
    check(reply.raw_id==cred.credential_id and int(ad.flags)&5==5 and secret is not None and len(secret)==32,'PRF verification')
    log.update(credential_sha256=sha(bytes(cred)),flags=int(ad.flags),counter=ad.counter)
    return cred,secret,log

def aad(entry):
    return canon({k:v for k,v in entry.items() if k!='wrapped'})
def unwrap(e,prf):
    check(set(e)=={'version','role','store','public','id','nonce','salt','wrapped'} and e['version']=='E55-1.1','envelope fields')
    return AESGCM(rk.kek(prf,bytes.fromhex(e['store']))).decrypt(bytes.fromhex(e['nonce']),bytes.fromhex(e['wrapped']),aad(e))
def open_one(ch,folder,live,device,r,sid,stage,tamper=False):
    e=json.loads((folder/'roles.json').read_bytes())[r]
    check(e['store']==sid and e['role']==r,'role binding')
    cred,prf,log=obtain(ch,r,live,device,e['public'],bytes.fromhex(e['salt']),stage=stage)
    check(cred.credential_id.hex()==e['id'],'credential binding')
    secret=unwrap(e,prf)
    check(len(secret)==32,'secret length')
    if tamper:
        log['C5']=[]
        for field in ('wrapped','nonce','salt','id','store'):
            broken=e.copy()
            v=bytearray.fromhex(e[field]);v[-1]^=1
            broken[field]=v.hex()
            try:unwrap(broken,prf)
            except InvalidTag:log['C5'].append(field)
            else:raise RuntimeError('accepted changed envelope')
    return secret,log

def hints(values):
    out=[]
    for b in values:
        for encoded in (b,b.hex().encode(),b.hex().upper().encode(),base64.b64encode(b)):
            out.append([((int.from_bytes(encoded[:8],'little')*11400714819323198485)&((1<<64)-1))>>48,len(encoded),sha(encoded)])
    return out

def provision(ch,folder,kind,path,live,dev):
    sid=uuid.uuid4().hex
    secrets_by_role=[secrets.token_bytes(32) for _ in 'AB']
    entries={};info={};excluded=None
    for r,secret in zip('AB',secrets_by_role):
        salt=secrets.token_bytes(32)
        cred,prf,info[r]=obtain(ch,r,live,dev[r],salt=salt,exclude=excluded)
        if excluded:check(cred.credential_id!=excluded.credential_id and cred.public_key!=excluded.public_key,'same role credential')
        excluded=cred
        nonce=os.urandom(12)
        e=dict(version='E55-1.1',store=sid,role=r,public=bytes(cred).hex(),id=cred.credential_id.hex(),nonce=nonce.hex(),salt=salt.hex())
        e['wrapped']=AESGCM(rk.kek(prf,bytes.fromhex(sid))).encrypt(nonce,secret,aad(e)).hex()
        check(unwrap(e,prf)==secret,'provisioning')
        entries[r]=e
        del prf
    report,truth=store.build(folder,kind,path,sid,secrets_by_role)
    (folder/'roles.json').write_bytes(canon(entries))
    a,b=secrets_by_role
    controls=[]
    for i in truth:
        for f in store.NAMES:
            u=unit(sid,i,f)
            controls.append(derive(u,gate.prf(a,u),gate.prf(b,u)))
    return report,truth,info,hints(secrets_by_role+controls),sha(canon(entries))

def control_worker(ch,folder,live,device,r,sid,ids,stage,single):
    secret,log=open_one(ch,folder,live,device,r,sid,stage,tamper=single)
    names=[unit(sid,i,f) for i in ids for f in store.NAMES]
    if single:
        # No peer, no broker output. Exercise the local negative decryption controls.
        denied=0
        for i in ids:
            for field in store.NAMES:
                u=unit(sid,i,field)
                one=gate.prf(secret,u)
                blob=store.slot(folder,int(i),field)
                try:AESGCM(derive(u,one,bytes(32))).decrypt(blob[:12],blob[12:],u.encode())
                except InvalidTag:denied+=1
                else:raise RuntimeError('one-role opening')
        from helpdesk import delivery_gate,der,X25519PrivateKey
        receiver=X25519PrivateKey.generate()
        staged={'naam':gate.wrap(der(receiver),gate.prf(secret,unit(sid,'00000427','naam')),canon([stage,r]))}
        delivered=delivery_gate({r:staged},['naam'])
        log.update(single_denied=denied,staged_control=len(staged),delivered=sum(len(x) for x in delivered))
        return delivered,log
    return [gate.prf(secret,u) for u in names],log

def cold(ch,folder,live,dev,sid,truth,phase):
    # Trusted provisioning control, never a service endpoint. Only 3 fixed rows.
    ids=list(truth)
    check(ids in (['00000001','00000427','06200000'],['00000001','00000427','00000512']),'control scope')
    counts=dict(readback=0,changed=0,customer=0,field=0)
    logs={};parts=[]
    for r in 'AB':
        (part,meta),exitinfo=invoke(control_worker,folder,live,dev[r],r,sid,ids,phase+' C4',False,forward=ch)
        logs[r]=dict(**meta,**exitinfo)
        parts.append(part)
    for i in ids:
        for f in store.NAMES:
            j=counts['readback']
            u=unit(sid,i,f)
            key=derive(u,parts[0][j],parts[1][j])
            blob=store.slot(folder,int(i),f)
            aes=AESGCM(key)
            plain=store.value(aes.decrypt(blob[:12],blob[12:],u.encode()))
            check(sha(plain)==truth[i][f],'cold readback')
            counts['readback']+=1
            for label,binding,packet in [('changed',u,blob[:-1]+bytes([blob[-1]^1])),('customer',unit(sid,'00000002',f),blob),('field',unit(sid,i,'other'),blob)]:
                try:aes.decrypt(packet[:12],packet[12:],binding.encode())
                except InvalidTag:counts[label]+=1
                else:raise RuntimeError('wrong binding')
    return counts,logs
