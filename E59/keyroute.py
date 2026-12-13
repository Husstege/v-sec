"""English Windows-only Gateway test. Reuse E55 WebAuthn and the Gateway 2 transport."""
import sys, os, hashlib, json, sqlite3, time, secrets, tempfile, platform, zipfile, shutil
import datetime as dt
from pathlib import Path
from dataclasses import replace
from multiprocessing import get_context

ROOT = Path(__file__).resolve().parent
KIT=ROOT/"dep"
LIB=KIT/".local"/"packages"
def need(ok,msg):
    if not ok: raise RuntimeError(msg)
def digest(p):
    with p.open("rb") as f: return hashlib.file_digest(f,"sha256").hexdigest()
sys.path[:0]=[str(ROOT),str(KIT),str(LIB)]
import keys55 as k
from trial import Staff, TASKS
from helpdesk import hw,e34,rk,AuthenticationResponse
from fido2.webauthn import AttestedCredentialData
from experiments.datalense_context.hardware import prf_output
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from gateway_lab import Sign,STAFF,RIGHTS,PINNED,public,wire,sha,verify
from channel import Channel, Worker, exchange
from adapter import book, counts, provision, day
ROLES={"left":"A","right":"B"}
DOMAIN="vsec-e59-1"
ID="00000427"
def sign_doc(t,reg):
    return dict(type=DOMAIN,approval_id=t["id"],invoice=t["customer"],fields=t["fields"],
                agent_label=t["user"],agent_key=sha(bytes.fromhex(reg["staff"][t["user"]]["public"])),
                destination_sha256=t["recipient"],not_after=t["expires"],
                purpose="One synthetic gateway lookup | "+t["job"]+" | "+sha(wire(t)))

def check_employee(reg,task,assertion):
    who=task["user"]
    meta=reg["staff"][who]
    cred=bytes.fromhex(meta["public"])
    need(AttestedCredentialData(cred).public_key[3]==-7,"employee algorithm")
    ok,_=e34.ApprovalVerifier(cred).check(sign_doc(task,reg),assertion)
    need(ok,"employee assertion")
    res=AuthenticationResponse.from_dict(assertion)
    ad=res.response.authenticator_data
    need(res.response.client_data.origin==e34.ORIGIN and int(ad.flags)&5==5 and ad.counter>meta["counter"],"employee verification")
    return ad.counter

def policy(reg,req,assertion,now):
    try:
        if set(req)!={"task","sig"} or req["sig"]!=sha(wire(assertion)):return "signature"
        t=req["task"]
        if set(t)!={"user","job","run","customer","fields","recipient","expires","id","purpose"}:return "format"
        check_employee(reg,t,assertion)
        u=t["user"]
        if t["purpose"]!="synthetic customer service" or t["run"]!=reg["run"] or t["customer"]!=ID or t["job"]!=STAFF[u]:return "scope"
        if t["recipient"]!=sha(bytes.fromhex(reg["dest"][u])):return "recipient"
        if type(t["expires"])!=int or not 0<t["expires"]-now<=300:return "expiry"
        if t["fields"] not in (list(RIGHTS[STAFF[u]]),[RIGHTS[STAFF[u]][0]]):return "fields"
        return "ok"
    except Exception:
        return "signature"

def peek(path,t):
    try:
        db=sqlite3.connect(path.as_uri()+"?mode=ro",uri=True)
        try:
            if db.execute("SELECT run FROM scope").fetchall()!=[(t["run"],)]:return "ledger"
            if db.execute("SELECT 1 FROM uses WHERE id=?",(t["id"],)).fetchone():return "replay"
            if db.execute("SELECT count(*) FROM uses WHERE staff=? AND day=?",(t["user"],day())).fetchone()[0]>=200:return "limit"
            return "ok"
        finally:db.close()
    except sqlite3.Error:
        return "ledger"

def precheck(reg,req,assertion,ledger):
    reason=policy(reg,req,assertion,time.time())
    return peek(ledger,req["task"]) if reason=="ok" else reason

def binding(role,req):
    return b"VSEC-GW-ROLE-1/"+role.encode()+b"/"+wire(req)
def clean_assertion(answer):
    doc=json.loads(json.dumps(dict(answer)))
    doc["clientExtensionResults"]={}
    return doc

def verify_role_assertion(info,req,role,proof,previous):
    cred=AttestedCredentialData(bytes.fromhex(info["credential"]))
    server=rk.roles_server()
    _,state=server.authenticate_begin([cred],user_verification=hw.UV,challenge=hashlib.sha256(binding(role,req)).digest())
    ans=AuthenticationResponse.from_dict(proof)
    server.authenticate_complete(state,[cred],ans)
    ad=ans.response.authenticator_data
    need(cred.public_key[3]==-7 and ans.raw_id==cred.credential_id and int(ad.flags)&5==5 and ad.counter>previous,"role counter or verification")
    return ad.counter

class Role:
    def __init__(self,reg,role,device,live,ledger,env,counter):
        self.args=(role,env,live,device)
        self.reg,self.ledger,self.counter=reg,ledger,counter
    def send(self,req):
        need(req==self.expected,"unexpected relay request to role")
        self.req=req
class Source:
    def __init__(self,worker):self.worker=worker
    def send(self,value):
        self.worker.send((value,self.assertion))
    def read(self):return self.worker.read()

SEQUENCE=[("mixed","fields"),("other-user","signature"),("other-recipient","signature"),
          ("other-customer","signature"),("valid","ok"),("replay","replay"),("over-limit","limit")]
def altered(task,case,reg):
    other="B" if task["user"]=="A" else "A"
    if case=="other-user":return dict(task,user=other)
    if case=="other-recipient":return dict(task,recipient=sha(bytes.fromhex(reg["dest"][other])))
    if case=="other-customer":return dict(task,customer="00000428")
    return task

def prompt(live,text):
    if live:
        print("\n"+text,flush=True)
        input("Press Enter when ready. ")
