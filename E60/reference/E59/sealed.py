"""Sealed-storage adapter for the existing Gateway Keys experiment."""
from pathlib import Path
import os, sys, json, time, hashlib, secrets
from dataclasses import replace
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT))
import keyroute as gw
from keyroute import k, need, digest, wire, sha, public, verify, Sign, AESGCM, hw, rk, ROLES
import store, receipt55
from helpdesk import gate, canon, unit, derive, unseal, der, X25519PrivateKey
from cryptography.exceptions import InvalidTag
from adapter import counts, day, book

def hashdoc(doc):
    return sha(wire(doc))

def signing_key(root,sid,r):
    return Sign.from_private_bytes(gate.hkdf(root,b"sealed-gw-role-v1/"+sid.encode()+b"/"+r.encode()))

def provision(ch,folder,kind,live,devices,table):
    hidden=[]
    # E56 format, plus a domain-separated verification key pinned before service.
    sid=secrets.token_hex(16)
    secrets_by_role=[os.urandom(32) for i in range(2)]
    entries,registration,roles={},{},{}
    excluded=None
    for r,secret in zip("AB",secrets_by_role):
        salt=os.urandom(32)
        cred,prf,log=k.obtain(ch,r,live,devices[r],salt=salt,exclude=excluded)
        need(log["counter"]>log["registration_counter"],"role enrollment counter")
        if excluded: need(cred.credential_id!=excluded.credential_id and cred.public_key!=excluded.public_key,"distinct role credentials")
        excluded=cred
        nonce=os.urandom(12)
        e=dict(version="E55-1.1",store=sid,role=r,public=bytes(cred).hex(),id=cred.credential_id.hex(),nonce=nonce.hex(),salt=salt.hex())
        e["wrapped"]=AESGCM(rk.kek(prf,bytes.fromhex(sid))).encrypt(nonce,secret,k.aad(e)).hex()
        need(k.unwrap(e,prf)==secret,"envelope roundtrip")
        entries[r]=e
        registration[r]=log
        roles[r]=dict(credential=e["public"],pk=public(signing_key(secret,sid,r)).hex(),commitment=hashdoc(e))
        hidden.extend([prf,signing_key(secret,sid,r).private_bytes_raw()])
        del prf
    report,truth=store.build(folder,kind,table,sid,secrets_by_role)
    (folder/"roles.json").write_bytes(canon(entries))
    controls=[]
    for i in truth:
        for f in store.NAMES:
            u=unit(sid,i,f)
            controls.append(derive(u,*(gate.prf(root,u) for root in secrets_by_role)))
    return report,truth,roles,registration,k.hints(secrets_by_role+controls),k.hints(hidden)

def guard():
    # Defence in depth for the Python path, not an OS sandbox.
    def audit(event,args):
        if event=="open" and args and str(args[0]).lower().endswith(".parquet"):
            raise PermissionError("no Parquet input in service worker")
        if event=="import" and args[0].split('.')[0] in ('duckdb','_duckdb'):
            raise PermissionError("no SQL customer engine in service worker")
    sys.addaudithook(audit)
    need(not ('duckdb' in sys.modules or '_duckdb' in sys.modules),"customer engine loaded")
    try:
        open("disabled.parquet","rb").close()
    except PermissionError as err:
        need(str(err)=="no Parquet input in service worker","guard probe")
        return True
    raise RuntimeError("guard inactive")

def commitment(r,req,parts_hash):
    return b"VSEC-sealed-gw-v1/"+gw.binding(r,req)+b"/"+bytes.fromhex(parts_hash)

def role_worker(ch,reg,req,assertion,r,entry,live,device,previous,ledger):
    guard()
    why=gw.precheck(reg,req,assertion,ledger)
    if why!="ok":return dict(vote=why,proof=None),None,None
    m=reg["roles"][r]
    sid=reg["run"]
    need(hashdoc(entry)==m["commitment"] and entry["role"]==r and entry["store"]==sid and
         m["credential"]==entry["public"],"store or role mismatch")
    start=time.monotonic_ns()
    k.ask(ch,live,"Release for "+req["task"]["job"]+". Insert ONLY key "+r+". Unlock role "+r+" once.")
    cl=k.client(live,device)
    if not live:cl.auth.counter=previous
    cred=gw.AttestedCredentialData(bytes.fromhex(m["credential"]))
    server=rk.roles_server()
    opts,state=server.authenticate_begin([cred],user_verification=hw.UV,challenge=hashlib.sha256(gw.binding(r,req)).digest())
    options=replace(opts.public_key,hints=hw.HINT,extensions={"prf":{"eval":{"first":bytes.fromhex(entry["salt"])}}})
    ans=cl.get_assertion(options).get_response(0)
    server.authenticate_complete(state,[cred],ans)
    evidence=gw.clean_assertion(ans)
    counter=gw.verify_role_assertion(m,req,r,evidence,previous)
    prf=gw.prf_output(ans)[1]
    need(prf is not None and len(prf)==32,"role PRF missing")
    opened=time.monotonic_ns()
    root=k.unwrap(entry,prf)
    signer=signing_key(root,sid,r)
    need(public(signer).hex()==m["pk"] and gw.precheck(reg,req,assertion,ledger)=="ok","expired or wrong key")
    need(gw.precheck(reg,req,assertion,ledger)=="ok","task changed")
    task=req["task"]
    pub=bytes.fromhex(reg["dest"][task["user"]])
    shares={f:gate.wrap(pub,gate.prf(root,unit(sid,task["customer"],f)),canon([r,task,f])) for f in task["fields"]}
    staged=receipt55.encode([shares])[0]
    h=hashdoc(staged)
    vote=dict(vote="ok",proof=dict(commit=h,signature=signer.sign(commitment(r,req,h)).hex()))
    return vote,dict(counter=counter,assertion=evidence,unlock_ns=opened-start,decision_ns=time.monotonic_ns()-opened),staged

class Role(gw.Role):
    def read(self):
        if self.screen!="ok":
            self.parts=None
            self.event=dict(started=False,unlock=None)
            return dict(vote=self.screen,proof=None)
        (reply,log,self.parts),event=k.invoke(role_worker,self.reg,self.req,self.assertion,*self.args,self.counter,self.ledger)
        self.event=dict(**event,unlock=log,started=True,exit_observed_ns=time.monotonic_ns())
        if log:self.counter=log["counter"]
        return reply

def signatures(reg,req,proof):
    try:
        return set(proof)==set(ROLES) and all(verify(bytes.fromhex(reg["roles"][r]["pk"]),
               bytes.fromhex(proof[label]["signature"]),commitment(r,req,proof[label]["commit"])) for label,r in ROLES.items())
    except (KeyError,ValueError,TypeError):
        return False

def authorised(reg,req,proof,staged):
    if not signatures(reg,req,proof) or set(staged)!=set(ROLES):return False
    task=req["task"]
    from helpdesk import delivery_gate
    if not all(staged.values()) or not delivery_gate({r:staged[l] for l,r in ROLES.items()},task["fields"]):return False
    for label,r in ROLES.items():
        fields=staged[label]
        if not fields or set(fields)!=set(task["fields"]) or proof[label]["commit"]!=hashdoc(fields):return False
        for f,env in fields.items():
            if set(env)!={"ad","ct","eph","nonce"} or env["ad"]!=canon([r,task,f]).hex():return False
    return True

def slot_spec(t,f):
    n=int(t["customer"])
    need(t["customer"]==gw.ID and f in store.ACTIVE and f in t["fields"],"invalid slot")
    j=store.NAMES.index(f)
    return dict(segment=1+(n-1)//store.PART,offset=((n-1)%store.PART)*1024+sum(store.WIDTH[:j]),size=store.WIDTH[j],field=f)

def read(folder,t,f,trace):
    rec=slot_spec(t,f)
    with store.file_for(folder,int(t["customer"])).open("rb",buffering=0) as stream:
        stream.seek(rec["offset"])
        block=stream.read(rec["size"])
    need(len(block)==rec["size"],"short encrypted slot")
    trace.append(rec)
    return block.hex()

def receipt(body):
    return b"sealed-gateway-source-v1/"+wire(body)

def inside(pipe,reg,ledger,folder):
    guard()
    signer=Sign.generate()
    pipe.send(public(signer))
    pending=None
    while (item:=pipe.recv()) is not None:
        if len(item)==2:
            need(pending is None,"unfinished request")
            req,assertion=item
            pending=(req,assertion,gw.precheck(reg,req,assertion,ledger))
            pipe.send(pending[2])
            continue
        incoming,assertion,staged=item
        need(set(incoming)=={"proof","task","sig"},"source schema")
        req={key:incoming[key] for key in ("task","sig")}
        proof=incoming["proof"]
        need(pending and pending[:2]==(req,assertion),"changed after source check")
        why=gw.precheck(reg,req,assertion,ledger)
        need(why==pending[2],"check changed")
        pending=None
        task=req["task"]
        output=None
        trace=[]
        elapsed=0
        controls=[]
        if why=="ok":
            if not authorised(reg,req,proof,staged):
                why="roles"
            else:
                for name,p,parts in [
                    ("missing",{"left":proof["left"]},staged),
                    ("substituted",dict(proof,right=proof["left"]),staged),
                    ("swapped",proof,dict(staged,right=staged["left"]))]:
                    need(not authorised(reg,req,p,parts),"accepted "+name)
                    controls.append(name)
                why=book(ledger,task,reg)
        if why=="ok":
            need(gw.policy(reg,req,assertion,time.time())=="ok","expired before read")
            started=time.monotonic_ns()
            blocks={f:read(folder,task,f,trace) for f in task["fields"]}
            need(gw.policy(reg,req,assertion,time.time())=="ok","expired before delivery")
            elapsed=time.monotonic_ns()-started
            output=dict(parts=staged,blocks=blocks)
        doc=dict(request=hashdoc(incoming),decision=why,delivery=hashdoc(output) if output else None,
                 delivery_ns=time.monotonic_ns() if output else None,read_ns=elapsed,reads=trace,budget=counts(ledger),controls=controls)
        pipe.send([dict(body=doc,signature=signer.sign(receipt(doc)).hex(),reply=output),None])

class Source(gw.Source):
    def screen(self,req):
        self.worker.send((req,self.assertion))
        reason=self.worker.read()
        for role in self.roles.values():role.screen=reason
    def send(self,value):
        self.worker.send((value,self.assertion,{l:x.parts for l,x in self.roles.items()}))

def decrypt_failure(key,block,ad):
    try:AESGCM(key).decrypt(block[:12],block[12:],ad)
    except InvalidTag:return
    raise RuntimeError("unexpected authentication")

def receive(reg,req,proof,reply,sk,wrong,truth,folder,total):
    elapsed=0
    t=req["task"]
    need(sha(der(sk))==t["recipient"] and set(reply["blocks"])==set(t["fields"]) and
         authorised(reg,req,proof,reply["parts"]),"delivery binding")
    results={}
    for f in t["fields"]:
        unit_id=unit(reg["run"],t["customer"],f)
        blob=bytes.fromhex(reply["blocks"][f])
        started=time.monotonic_ns()
        pieces=[]
        for label,r in ROLES.items():
            env={a:bytes.fromhex(b) for a,b in reply["parts"][label][f].items()}
            ad=canon([r,t,f])
            try:unseal(wrong,env,ad)
            except InvalidTag:pass
            else:raise RuntimeError("wrong recipient")
            piece=unseal(sk,env,ad)
            need(len(piece)==32,"contribution size")
            decrypt_failure(derive(unit_id,piece,bytes(32)),blob,unit_id.encode())
            pieces.append(piece)
        key=derive(unit_id,*pieces)
        data=store.value(AESGCM(key).decrypt(blob[:12],blob[12:],unit_id.encode()))
        elapsed+=time.monotonic_ns()-started
        need(sha(data)==truth[t["customer"]][f],"wrong synthetic value")
        decrypt_failure(key,blob[:-1]+bytes([blob[-1]^1]),unit_id.encode())
        decrypt_failure(key,blob,unit(reg["run"],"00000428",f).encode())
        decrypt_failure(key,blob,unit(reg["run"],t["customer"],"restricted").encode())
        # Test oracle only. Additional reads from disk do not go via the gateway.
        opened=[]
        for n in (1,427,total):
            for field in store.ACTIVE:
                test=store.slot(folder,n,field)
                if n==427 and field==f:need(test==blob,"segment mismatch")
                try:AESGCM(key).decrypt(test[:12],test[12:],unit(reg["run"],f"{n:08d}",field).encode())
                except InvalidTag:continue
                opened.append([n,field])
        need(opened==[[427,f]],"cross-slot isolation")
        results[f]=dict(tested=12,opened=opened,wrong_recipient_denials=2,one_share_denials=2,
                        changed_ciphertext_denied=True,changed_customer_denied=True,changed_field_denied=True)
    return results,elapsed
