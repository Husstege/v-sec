"""E60 lab adapter. exercise derived from V-SEC by Emil Husstege, E59/runner.py.
Modifications: receive keys from test profiles, yield one control per HTTP call.
This adapter is a fixed protocol driver, never installed as an application endpoint."""
import sys, time, secrets, json, os, tempfile, platform
import datetime as dt
from pathlib import Path
from core.base import HOME,REF,store,inventory,public
from core.service import Session,init,signed
from sealed import (gw, k, need, digest, wire, sha, verify, receipt55,
                    X25519PrivateKey, der, counts, Role, Source, inside, receipt, ROLES)
from keyroute import (STAFF, Staff, prompt, AttestedCredentialData, get_context, Worker,
                      TASKS, ID, clean_assertion, AuthenticationResponse, sign_doc,
                      check_employee, SEQUENCE, altered, exchange, Channel)
import sealed,audit59

def exercise(d,channel,truth,ledger,reg,registration,wrapped,dev,folder,live,profiles):
    employees={}
    recipients={}
    for u in "AB":
        d["phase"]="register "+u
        prompt(live,"Insert ONLY key "+u+". Register employee "+u+" for "+STAFF[u]+".")
        staff=Staff(u,live,employees["A"].cred if u=="B" else None)
        employees[u]=staff
        reg["staff"][u]=dict(public=staff.credential.hex(),counter=staff.count)
        sk=X25519PrivateKey.from_private_bytes(bytes.fromhex(profiles[u]["private"]))
        recipients[u]=sk
        reg["dest"][u]=der(sk).hex()
    need(len({AttestedCredentialData(bytes.fromhex(v)).credential_id for v in
        [r["credential"] for r in reg["roles"].values()]+[r["public"] for r in reg["staff"].values()]})==4,"credential separation")

    need(counts(ledger)=={"A":199,"B":199},"start counts")
    roles={name:Role(reg,r,dev[r],live,ledger,wrapped[r],registration[r]["counter"]) for name,r in ROLES.items()}
    w=Worker(get_context("spawn"),inside,reg,ledger,folder)
    d["source_key"]=w.pk.hex()
    adapter=Source(w)
    adapter.roles=roles
    try:
        for u in "BA":
            other="A" if u=="B" else "B"
            prompt(live,"Use ONLY key "+u+" for "+STAFF[u]+". Three signed TEST requests. The first and last must be denied.")
            for j,fields in enumerate(TASKS[u]):
                d["phase"]=u+" task "+str(j+1)
                if j==2:prompt(live,"Return to employee key "+u+" ONLY for the final request.")
                task=dict(user=u,customer=ID,fields=fields,run=reg["run"],job=STAFF[u],
                          recipient=sha(bytes.fromhex(reg["dest"][u])),purpose="synthetic customer service",
                          id=secrets.token_hex(16),expires=int(time.time())+300)
                print("\n"+["1/3 MIXED permissions. Expect full refusal.","2/3 ALLOWED. Expect opening 200. Unlock roles A then B when prompted.",
                           "3/3 LIMIT. Expect refusal of attempt 201."][j],flush=True)
                print("Expected recipient "+u+": "+task["recipient"],flush=True)
                print("One synthetic gateway lookup. Expires "+dt.datetime.fromtimestamp(task["expires"],dt.timezone.utc).isoformat())
                employee=time.monotonic_ns()
                assertion=clean_assertion(AuthenticationResponse.from_dict(employees[u].sign(sign_doc(task,reg))))
                check_employee(reg,task,assertion)
                d["approvals"].append(dict(task=task,assertion=assertion,employee_ns=time.monotonic_ns()-employee))
                for case,expected in [SEQUENCE[:1],SEQUENCE[1:6],SEQUENCE[6:]][j]:
                    d["phase"]=u+" "+case
                    req=dict(task=altered(task,case,reg),sig=sha(wire(assertion)))
                    for role in roles.values():
                        role.expected=req
                        role.assertion=assertion
                    adapter.assertion=assertion
                    adapter.screen(req)
                    at=int(time.time())
                    incoming,votes,answer,_=exchange(channel,roles,[adapter],[dict(case=case,request=req)])[0]
                    doc=answer["body"]
                    need(verify(w.pk,bytes.fromhex(answer["signature"]),receipt(doc)),"source signature")
                    need(doc["request"]==sha(wire(incoming)) and doc["decision"]==expected and
                         votes==dict.fromkeys(ROLES,expected),"unexpected result "+case)
                    reply=answer["reply"]
                    results={}
                    if expected=="ok":
                        need(sealed.signatures(reg,req,incoming["proof"]) and sha(wire(reply))==doc["delivery"],"release")
                        results,recipient_ns=sealed.receive(reg,req,incoming["proof"],reply,recipients[u],recipients[other],truth,folder,d["storage"]["verified"])
                        d["disclosures"][u]=dict(private_test_key=recipients[u].private_bytes_raw().hex(),
                            units={f:sealed.unit(reg["run"],ID,f) for f in task["fields"]},reply=reply,recipient_ns=recipient_ns)
                        need(doc["reads"]==[sealed.slot_spec(task,f) for f in task["fields"]],"read mismatch")
                    else:
                        need(reply is None and not incoming["proof"] and doc["delivery"] is None and not doc["reads"]
                             and all(not x.parts and not x.event["unlock"] for x in roles.values()),"unexpected delivery")
                    d["rows"].append(dict(incoming=incoming,votes=votes,case=case,at=at,body=doc,
                       signature=answer["signature"],roles={name:x.event for name,x in roles.items()},recipient=results))
                    yield d["rows"][-1], reply
    finally:
        d["source_exit"]=w.close()
    need(counts(ledger)=={"A":200,"B":200},"budget")
    need(len(d["rows"])==14 and sum(len(r["recipient"]) for r in d["rows"])==4 and
         sum(v["size"] for r in d["rows"] for v in r["body"]["reads"])==320,"read totals")


def provision(pipe,folder,kind,live,dev,table,build):
    store.ROOT=build
    return sealed.provision(pipe,folder,kind,live,dev,table)

class Control(Session):
    def request(self,c,p):
        with self.lock:
            need(self.index<14 and self.ready is None,'protocol order')
            u='BA'[self.index//7]
            pos=self.index%7
            owner={'B':'sales','A':'finance'}[u]
            fields=TASKS[u][0 if pos==0 else 2 if pos==6 else 1]
            need(c['owner']==owner and p==dict(task='customer_contact' if u=='B' else 'customer_finance',
                 record=ID,fields=fields),'unexpected protocol input')
            try:row,reply=next(self.sequence)
            except BaseException:
                import traceback
                traceback.print_exc()
                raise
            self.index+=1
            if reply:
                task=row['incoming']['task']
                need(task['recipient']==sha(bytes.fromhex(c['dest'])) and task['fields']==fields and task['customer']==ID,'recipient')
                self.ready=(task,reply,row['body']['reads'])
                return super().request(c,p)
            rid=secrets.token_hex(16)
            task=dict(**p,owner=owner,recipient=sha(bytes.fromhex(c['dest'])),id=rid,store=self.cfg['store'],expires=int(time.time())+300)
            with self.transaction() as db:
                db.execute("INSERT INTO req VALUES(?,?,?,'denied',NULL,NULL)",(rid,owner,wire(task).decode()))
                return self.finish(db,task,'denied')
    def release(self,c,t):
        old,reply,reads=self.ready
        need(old['recipient']==t['recipient'] and old['customer']==t['record'] and old['fields']==t['fields']
             and old['expires']>time.time() and old['run']==t['store'],'E59 binding')
        self.ready=None
        return dict(blocks=reply['blocks'],parts={'A':reply['parts']['left'],'B':reply['parts']['right']},task=old),reads

def run(live,table,home,remote,identity):
    from scale import build_writer
    from api import serve
    from vsec import Client
    build=home/'writer'
    build_writer(build)
    folder=home/'sealed'
    mode='hardware' if live else 'simulation'
    kind='telnova-v0.4' if table else 'quick'
    dev=k.devices(live)
    (storage,truth,roles,registration,patterns,hidden),setup=k.invoke(provision,folder,kind,live,dev,table,build)
    reg=dict(run=storage['store'],roles=roles,staff={},dest={})
    ledger=home/'staff.sqlite'
    gw.provision(ledger,reg)
    d=dict(id='control-'+secrets.token_hex(6),sources=audit59.inventory(),kind=kind,mode=mode,storage=storage,setup=registration,
           registry=reg,provisioner=setup,approvals=[],rows=[],disclosures={},route='linux' if remote else 'local')
    wrapped=json.loads((folder/'roles.json').read_bytes())
    original=receipt55.expected(kind,table)
    profiles={}
    lab=home/'lab'
    init(lab,True)
    # This isolated driver uses E59 storage and approvals. The general service is never exposed.
    for path in [lab/'service.json',*list((lab/'clients').glob('*.json'))]:
        profile=json.loads(path.read_bytes())
        profile['store']=reg['run']
        path.write_bytes(wire(profile))
        if path.stem in ('finance','sales'):profiles['A' if path.stem=='finance' else 'B']=profile
    import sqlite3
    conn=sqlite3.connect(lab/'ledger.db')
    with conn:
        conn.execute('UPDATE meta SET store=?',(reg['run'],))
        conn.execute('DELETE FROM blocks')
    conn.close()
    s=Control(lab)
    s.bridge=s
    s.index=0
    s.mode='hardware-control' if live else 'software-control'
    s.ready=None
    ch=Channel(remote,identity,{f:v.decode() for f,v in original.items()})
    s.sequence=exercise(d,ch,truth,ledger,reg,registration,wrapped,dev,folder,live,profiles)
    done=False
    receipts=[]
    try:
        with serve(s) as port:
            for u,owner,name in [('B','sales','customer_contact'),('A','finance','customer_finance')]:
                client=Client(lab/'clients'/(owner+'.json'),port)
                for pos,(case,why) in enumerate(SEQUENCE):
                    fields=TASKS[u][0 if pos==0 else 2 if pos==6 else 1]
                    r=client.wait_and_receive(client.request(name,ID,fields))
                    body=client.verify(r['receipt'])
                    need(body['status']==('delivered' if why=='ok' else 'denied'),'sdk decision')
                    need(body['bytes']==sum(x['size'] for x in d['rows'][-1]['body']['reads']),'read count')
                    if why=='ok':need(r['data']=={f:original[f].decode() for f in fields},'client output')
                    receipts.append(r['receipt'])
                    print(owner,case,why,body['bytes'],flush=True)
                client.close()
            need(next(s.sequence,None) is None,'unexpected extra decision')
            done=True
    finally:
        s.sequence.close()
        d['relay']=ch.close(done)
        s.close()
    d.update(post=[digest(folder/'data'/p['name']) for p in storage['parts']],phase='complete',status='PASS')
    _,summary=audit59.decisions(d,mode)
    matched=audit59.disclosures(d,table,folder/'data')
    del d['disclosures']
    d.update(summary=summary,matched=matched,api_receipts=receipts,api_key=public(s.signer),scope='E60 scripted comparison only; E59 copy tests excluded')
    return d

def main():
    live=sys.argv[1]=='hardware'
    need(sys.argv[1] in ('hardware','simulation'),'invalid mode')
    inventory()
    table=Path(sys.argv[2]).resolve() if len(sys.argv)>2 else None
    remote=identity=None
    if live:
        need(sys.platform=='win32' and table and table.is_file(),'supply synthetic TelNova table on Windows')
        remote=os.environ['E59_RELAY']
        identity=Path(os.environ['E59_IDENTITY'])
        need(remote and identity.is_file() and os.environ['E59_HOST'],'missing Linux relay')
        need(digest(table)==audit59.TABLE,'input hash mismatch')
        need(input('Hardware only. Verify publication and isolated setup. Type E60-HARDWARE: ')=='E60-HARDWARE','cancelled')
    target=HOME/'results'/('control-'+str(time.time_ns())+'.json')
    target.parent.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory() as root:
        try:report=run(live,table,Path(root),remote,identity)
        except BaseException as e:
            target.with_suffix('.failed.json').write_text(json.dumps(dict(error=type(e).__name__,hardware=live)))
            raise
        target.write_text(json.dumps(report,indent=2))
    print(report['summary'])
if __name__=='__main__':main()
