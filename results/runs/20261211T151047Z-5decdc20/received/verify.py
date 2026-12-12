"""Offline controle met Python 3.12, fido2 2.2.1 en cryptography. Gebruik: python verify.py run"""
import argparse
import base64
import hashlib
import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fido2.server import Fido2Server
from fido2.utils import websafe_encode
from fido2.webauthn import AuthenticationResponse, PublicKeyCredentialRpEntity, RegistrationResponse, UserVerificationRequirement

def require(test, label):
    if not test:
        raise ValueError(label)

def canonical(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), allow_nan=False, ensure_ascii=False).encode()

def sha(b):
    return hashlib.sha256(b).hexdigest()

def markers(value):
    b = value.encode("ascii")
    return (b, value.encode("utf-16-le"), b.hex().encode(), b.hex().upper().encode(), base64.b64encode(b))

def check(root):
    root = root.resolve()
    def raw(n):
        p = (root/n).resolve()
        require(p.is_relative_to(root), "Pad buiten de runmap")
        return p.read_bytes()
    def load(n): return json.loads(raw(n))
    r, imp, fx, manifest = map(load, ("stdout.json","import.json","fixture.json","manifest.json"))
    require(len(manifest)==241 and all(sha(raw(n))==h for n,h in manifest.items()), "Runmanifest")
    require(r["mode"]=="windows-key-A" and r["phase"]=="complete" and r["passed"] is True and not r["git_dirty"], "Hardwarestatus")
    require(r["commit"]=="6744b1650a11d6841a092338e5c437f1b73e987b", "Meetcommit")
    ids=range(427,459)
    require(set(imp["hashes"])=={f"factuur-{i}.json" for i in ids} and imp["files"]==32
            and imp["route"]=="ConsumerVaultControl.SyncVisibleVaultFolder","Importset")
    truth=[]
    names={}
    for i in ids:
        n=f"factuur-{i}.json"
        data=raw("operator/"+n)
        require(sha(data)==imp["hashes"][n],"Invoer "+n)
        row=json.loads(data)
        require(row["invoice"]==i and set(row)=={"invoice","status","amount","iban"},"Factuurschema "+n)
        for j,f in enumerate(("status","amount","iban"),1):
            truth.append(dict(invoice=i,field=f,value=row[f]))
            names[f"R00{j}/{i:04d}"]=row[f]
    require(truth==fx["cells"]==load("operator/expected.json") and len(set(names.values()))==96,"Unieke bronwaarden")
    ix=imp["index"]
    require(ix==fx["pack_index"] and set(ix)==set(names) and len(set(ix.values()))==96,"Index")
    target=ix["R001/0427"]
    require(r["U2"]==dict(packs_tested=96,opened=[target],closed=95) and r["positive_controls"]==96,"Readeruitslag")
    require(r["U1"]["received_pack"]==target==r["target_pack"] and r["U1"]["value"]==names["R001/0427"] and r["U1"]["correct_status"],"Status tegen bron")
    rec=r["approval_record"]
    require(rec["agent_label"]=="Grok" and rec["invoice"]==427 and rec["fields"]==["status"]
            and rec["destination_sha256"]==r["recipient_A_sha256"]!=r["recipient_B_sha256"],"Taak")
    w=r["webauthn"]
    server=Fido2Server(PublicKeyCredentialRpEntity(id="approve.vsec.test",name="VSEC"),verify_origin=lambda origin:origin=="https://approve.vsec.test")
    reg=RegistrationResponse.from_dict(w["registration_response"])
    assertion=AuthenticationResponse.from_dict(r["assertion_public"])
    state={"user_verification":UserVerificationRequirement.REQUIRED,"challenge":w["registration_options"]["challenge"]}
    registered=server.register_complete(state,reg)
    cred=registered.credential_data
    require(cred.public_key[3]==-7 and reg.raw_id==cred.credential_id and bytes(cred).hex()==r["credential_public"],"Publieke credential")
    require(w["registration_response"]["authenticatorAttachment"]==r["assertion_public"]["authenticatorAttachment"]=="cross-platform","Externe authenticator")
    def verify_task(t):
        state["challenge"]=websafe_encode(hashlib.sha256(canonical(t)).digest())
        server.authenticate_complete(state,[cred],assertion)
    verify_task(rec)
    for delta in [{"fields":["amount"]},{"invoice":428},{"destination_sha256":r["recipient_B_sha256"]}]:
        try: verify_task({**rec,**delta})
        except ValueError: continue
        raise ValueError("Gewijzigde taak geaccepteerd")
    require(registered.counter==w["counter"]["registration"]<w["counter"]["assertion"]==assertion.response.authenticator_data.counter,"Tellers")
    pub=Ed25519PublicKey.from_public_bytes(bytes.fromhex(r["broker_public"]))
    events=[]
    for line in raw("broker/broker-audit.jsonl").splitlines():
        obj=json.loads(line); e=obj["event"]
        pub.verify(bytes.fromhex(obj["signature"]),canonical(e))
        events.append(e)
    require([e["kind"] for e in events]==["setup","approval"]+["lookup"]*5 and events[0]["clients"][rec["agent_key"]]=="Grok"
            and events[0]["broker"]==r["broker_public"] and events[1]["approval_id"]==rec["approval_id"] and events[1]["accepted"],"Auditvolgorde")
    sequence=[("status",427,None),("amount",427,"A_amount"),("iban",427,"A_iban"),("status",428,"A_other_invoice"),("status",427,"B_status")]
    for i,(field,inv,label) in enumerate(sequence,1):
        e=events[i+1]; req=e["request"]; args=req["body"]
        require((e["client"],args["key"],args["invoice"],args["field"])==("Grok",rec["agent_key"],inv,field),"Getekend verzoek")
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(args["key"])).verify(bytes.fromhex(req["signature"]),canonical(args))
        reply=load(f"broker/received/response-{i:02}.bin"); body=reply["body"]
        pub.verify(bytes.fromhex(reply["signature"]),canonical(body))
        require(body["request_hash"]==sha(canonical(req)),"Antwoordbinding")
        if label:
            require(set(body)=={"request_hash","result"} and body["result"]==e["result"]=="denied"
                    and e["shares"]==e["pack_bytes"]==0 and r["U4"][label]==dict(result="denied",shares=0,pack_bytes=0,payload_present=False),"Weigering "+label)
        else:
            require(body["result"]==e["result"]=="released" and body["pack_id"]==target and body["unit"]=="R001/0427"
                    and len(body["shares"])==e["shares"]==r["U1"]["shares"]==2,"Vrijgave")
            files={k:base64.b64decode(v,validate=True) for k,v in body["pack"].items()}
            originals={p.relative_to(root/"vault"/target).as_posix():p.read_bytes() for p in (root/"vault"/target).rglob("*") if p.is_file()}
            require(len(files)==2 and files==originals and sum(map(len,files.values()))==e["pack_bytes"]==r["U1"]["pack_bytes"],"Ontvangen pack")
            for n,data in files.items(): require(data==raw("broker/received/pack-01/"+target+"/"+n),"Ontvangen packbestand")
    vault_files=[p for p in (root/"vault").rglob("*") if p.is_file()]
    received=[p for p in (root/"broker/received").rglob("*") if p.is_file()]
    require(len(vault_files)==192 and len(received)==7 and {p.name for p in (root/"vault").iterdir()}==set(ix.values()),"Opslaginventaris")
    values=set(names.values())
    for where, paths, to_check in [("vault",vault_files,values),("ontvanger",received,values-{r["U1"]["value"]})]:
        needles=[m for v in to_check for m in markers(v)]
        for p in paths:
            data=p.read_bytes()
            require(all(m not in data for m in needles),where+": leesbare veldwaarde")
    return {"run_id":r["run_id"],"commit":r["commit"],"hashes_verified":len(manifest),"source_invoices":32,
            "unique_source_values":len(values),"verified_audit_signatures":len(events),"verified_signed_requests":5,
            "verified_signed_responses":5,"verified_original_assertion":True,"rejected_modified_tasks":3,
            "value_from_source_matches_recipient_report":r["U1"]["value"],"approved_pack_bytes":r["U1"]["pack_bytes"],
            "denied_requests":4,"reported_reader_result":r["U2"],"stored_vault_blobs_scanned":len(vault_files),
            "agent_files_scanned":len(received),"withheld_values_found":0}

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("run",type=Path)
    print(json.dumps(check(p.parse_args().run),indent=2))
