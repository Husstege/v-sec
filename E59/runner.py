"""V-SEC sealed gateway | E59."""
import sys, time, secrets, json, platform
from pathlib import Path
import datetime as dt
sys.path.insert(0,str(Path(__file__).resolve().parent))
import sealed
from sealed import (gw, ROOT, k, need, digest, wire, sha, verify, receipt55,
                    X25519PrivateKey, der, counts, Role, Source, inside, receipt, ROLES)
from keyroute import (STAFF, Staff, prompt, AttestedCredentialData, get_context, Worker,
                      TASKS, ID, clean_assertion, AuthenticationResponse, sign_doc,
                      check_employee, SEQUENCE, altered, exchange, Channel)

import os, json, zipfile, shutil, copies, audit59
from keyroute import day
WRITER="c66ba3b8c8d910473c36c1fed31b3d2e80763c460ab76711dc3e8c06192174a6"

def exercise(d,channel,truth,ledger,reg,registration,wrapped,dev,folder,live):
    employees={}
    recipients={}
    for u in "AB":
        d["phase"]="register "+u
        prompt(live,"Insert ONLY key "+u+". Register employee "+u+" for "+STAFF[u]+".")
        staff=Staff(u,live,employees["A"].cred if u=="B" else None)
        employees[u]=staff
        reg["staff"][u]=dict(public=staff.credential.hex(),counter=staff.count)
        sk=X25519PrivateKey.generate()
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
                    print(u,case,expected,sum(v["size"] for v in doc["reads"]),"encrypted bytes",flush=True)
    finally:
        d["source_exit"]=w.close()
    need(counts(ledger)=={"A":200,"B":200},"budget")
    need(len(d["rows"])==14 and sum(len(r["recipient"]) for r in d["rows"])==4 and
         sum(v["size"] for r in d["rows"] for v in r["body"]["reads"])==320,"read totals")

def session(d,home,table,live):
    folder=home/'sealed'
    ledger=home/'staff.sqlite'
    dev=k.devices(live)
    d["phase"]="provision"
    (storage,truth,roleinfo,registration,patterns,hidden),setup=k.invoke(sealed.provision,folder,d["kind"],live,dev,table)
    need(storage["writer"]==digest(gw.KIT/'.local/bin/Scale.dll') and setup["exit"]==0,"writer or worker")
    reg=dict(run=storage["store"],roles=roleinfo,staff={},dest={})
    d.update(registry=reg,storage=storage,setup=registration,provisioner=setup,approvals=[],rows=[],disclosures={},copies={})
    original=receipt55.expected(d["kind"],table)
    need(all(sha(x)==truth[ID][f] for f,x in original.items()),"oracle mismatch")
    wrapped=json.loads((folder/"roles.json").read_bytes())
    gw.provision(ledger,reg)
    d["phase"]="before copy controls"
    d['copies']['before']=copies.inspect_copy(home,storage,truth,patterns,dev,"Before")
    need(day()==d['day'],"calendar day changed")
    d["phase"]="relay"
    channel=Channel(os.environ['E59_RELAY'],Path(os.environ['E59_IDENTITY']),{f:v.decode() for f,v in original.items()})
    clean=False
    try:
        exercise(d,channel,truth,ledger,reg,registration,wrapped,dev,folder,live)
        clean=True
    finally:
        d["relay"]=channel.close(clean)
    d["phase"]="after copy controls"
    (home/'session.json').write_bytes(wire(dict(registry=reg,approvals=d['approvals'],rows=d['rows'])))
    d['copies']['after']=copies.inspect_copy(home,storage,truth,patterns,dev,"After")
    d['phase']="verification"
    need(day()==d['day'],"calendar day changed")
    d['post']=[digest(folder/"data"/p["name"]) for p in storage["parts"]]
    need(d["post"]==[p["sha256"] for p in storage["parts"]],"store changed")
    candidate=dict(d,status='PASS',phase='complete',end=dt.datetime.now(dt.timezone.utc).isoformat())
    import start
    start.verify(d["commit"])
    audit59.verify(candidate,table,folder/'data',rehash=False)
    copies.clean(wire(candidate),patterns+hidden)
    return candidate

def main():
    mode=sys.argv[1]
    live=mode=='hardware'
    need(mode in ('simulation','hardware','quick'),'mode')
    quick=mode=='quick'
    import start
    if live:need(len(sys.argv)==4 and sys.argv[3],"preregistered commit required")
    start.verify(sys.argv[3] if live else None)
    if quick:sys.argv[1]='simulation'
    table=None if quick else Path(sys.argv[2]).resolve()
    if table:need(not table.is_relative_to(ROOT) and digest(table)==gw.PINNED,'input must be outside kit')
    need(shutil.disk_usage(ROOT).free>(2 if quick else 15)*10**9,'free space')
    need(shutil.disk_usage(__import__('tempfile').gettempdir()).free>(1 if quick else 8)*10**9,'temporary space')
    print("Checking the Linux relay. No employee data in this check.")
    test=Channel(os.environ['E59_RELAY'],Path(os.environ['E59_IDENTITY']),
        {f:v.decode() for f,v in receipt55.expected('quick',None).items()})
    test.close(True)
    ident=dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ-")+secrets.token_hex(4)
    home=ROOT/'results'/ident
    home.mkdir(parents=True)
    print("Run",ident,flush=True)
    d=dict(id=ident,mode="hardware" if live else "simulation",kind="quick" if quick else "telnova-v0.4",
           day=day(),python=platform.python_version(),status='FAIL',phase='confirmation',route='linux',
           sources=audit59.inventory(),commit=sys.argv[3] if live else None)
    out=home.with_suffix('.zip')
    def archive(target,data):
        body=wire(data)
        with zipfile.ZipFile(target,'x',zipfile.ZIP_DEFLATED) as z:
            z.writestr('measurement.json',body)
            z.writestr('SHA256SUMS.txt',sha(body)+'  measurement.json\n')
    try:
        if live:
            print("Two external keys. Connect only A first. Enter PIN only in Windows. Cancel if unsure.")
            print("Four new test registrations. Both copy tests also ask for A, B, A, B.")
            print("Sign only the described synthetic tasks. Mixed and over-limit requests should be refused.")
            need(input("Type START and press Enter. ").strip()=="START","cancelled")
        # Workers get no table argument. The path remains in the trusted coordinator.
        sys.argv[2:]=[]
        candidate=session(d,home,table,live)
        d["phase"]="archive validation"
        temp=home/'pending.zip'
        archive(temp,candidate)
        audit59.verify(audit59.read(temp),table,home/'sealed'/'data',rehash=False)
        temp.rename(out)
    except BaseException as ex:
        d["error"]=type(ex).__name__
        print("FAIL during",d['phase'])
        if not out.exists():archive(out,d)
        raise
    finally:
        if out.exists():
            out.with_suffix('.zip.sha256').write_text(digest(out)+'  '+out.name+'\n',encoding='ascii')
            print("Private evidence",out,digest(out),flush=True)
    print("PASS",mode,"| 2 releases, 12 denials, 4 values matched, C1-C5 before and after.")
    print("Public preregistration must be checked separately. No upload.")

if __name__=="__main__":main()
