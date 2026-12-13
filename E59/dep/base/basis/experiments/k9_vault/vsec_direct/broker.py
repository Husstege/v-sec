"""Loopback-only experimental broker. Operator controls are available on stdin only."""
import argparse
import hashlib
import json
import os
import secrets
import sys
import tempfile
import threading
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from wire import Ed25519PrivateKey, Ed25519PublicKey, canonical, provision

FIELDS = {"status":"R001", "amount":"R002", "iban":"R003"}
RIGHTS = {"GPT":["status"], "Claude":["amount"], "Grok":["status","amount"]}


class Broker:
    def __init__(self, repo, creds, output, port):
        sys.path.insert(0,str(repo.resolve()))
        from experiments.vlm_gate import cosign, run
        self.gate, self.lock = cosign, threading.Lock()
        self.epoch = uuid.uuid4().hex
        self.signer = Ed25519PrivateKey.generate()
        self.pub = self.signer.public_key().public_bytes_raw().hex()
        self.registry, self.seen = {}, set()
        for client, fields in RIGHTS.items():
            pub, destination = provision(creds,client,port,self.epoch,self.pub)
            self.registry[pub] = (client, destination)
            cosign.SCOPE[client] = [FIELDS[f] for f in fields]
        # Reuse E15's unit key derivation and encrypted share release with a three-unit fixture.
        class Invoice(run.Store):
            def __init__(self):
                seed = secrets.token_bytes(32)
                self.split = True
                self.s_single, self.s_a, self.s_b = (run.hkdf(seed,k) for k in (b"single",b"role-A",b"role-B"))
                self.manifest_shares, self.blobs = None, {}
                values = {"status":"SETTLED", "amount":f"EUR {100+secrets.randbelow(900)}.74",
                          "iban":"TEST-"+secrets.token_hex(12)}
                for field,value in values.items():
                    unit = run.unit_name(FIELDS[field],427)
                    nonce = secrets.token_bytes(12)
                    self.blobs[unit] = nonce,run.AESGCM(self.unit_key(unit)).encrypt(nonce,value.encode(),unit.encode())
        self.vault = Invoice()
        keys = cosign.RoleKeys()
        self.hosts = [cosign.Host("VSEC_VLM_COSIGN",r,self.vault,keys,run.CONTRACT) for r in ("A","B")]
        self.output = output
        self.log("setup", {"epoch":self.epoch,"broker":self.pub,
                           "clients":{k:v[0] for k,v in self.registry.items()},"rights":RIGHTS})

    def log(self, kind, event):
        record = {"kind":kind, **event}
        line = {"event":record,"signature":self.signer.sign(canonical(record)).hex()}
        with self.output.open("ab") as f:
            f.write(canonical(line)+b"\n")

    def revoke(self, name):
        with self.lock:
            self.gate.SCOPE[name] = []
            self.log("revoke",{"client":name})

    def handle(self, msg):
        with self.lock:
            body = msg["body"]
            if set(msg) != {"body","signature"} or set(body) != {"key","invoice","epoch","field","nonce"}:
                raise ValueError("schema")
            client, dest = self.registry[body["key"]]
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(body["key"])).verify(
                bytes.fromhex(msg["signature"]),canonical(body))
            if (body["epoch"] != self.epoch or type(body["invoice"]) is not int or body["invoice"] != 427
                    or body["field"] not in FIELDS or uuid.UUID(hex=body["nonce"]).hex != body["nonce"]
                    or body["nonce"] in self.seen):
                raise ValueError("invalid or duplicate request")
            self.seen.add(body["nonce"])
            g = self.gate
            req = dict(subject=client,region=FIELDS[body["field"]],unit=427,version=g.MANIFEST_VERSION,
                       not_after=g.NOW+60,nonce=body["nonce"])
            a,b = self.hosts
            da = a.prepare(req,dest) or (None,None)
            db = b.prepare(req,dest) or (None,None)
            releases = [a.release(req,dest,*db), b.release(req,dest,*da)]
            result = dict(request_hash=hashlib.sha256(canonical(msg)).hexdigest(),result="denied")
            nbytes = 0
            if all(releases):
                name = g.unit_name(req["region"],req["unit"])
                if any(r[0] != name for r in releases):
                    raise RuntimeError("unit mismatch")
                nonce, ct = self.vault.blobs[name]
                nbytes = len(nonce)+len(ct)
                result.update(result="released",unit=name,nonce=nonce.hex(),ct=ct.hex(),
                              shares=[{k:v.hex() for k,v in r[1].items()} for r in releases])
            self.log("lookup",dict(client=client,request=msg,result=result["result"],ciphertext_bytes=nbytes,
                                   shares=sum(r is not None for r in releases)))
            return {"body":result,"signature":self.signer.sign(canonical(result)).hex()}


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        try:
            if self.path != "/lookup" or "Origin" in self.headers:
                raise ValueError()
            size = int(self.headers["Content-Length"])
            if not 0 < size <= 4096:
                raise ValueError()
            response = self.server.broker.handle(json.loads(self.rfile.read(size)))
        except (ValueError, KeyError, TypeError, InvalidSignature):
            self.send_error(403)
            return
        self.send_response(200)
        self.send_header("Content-Type","application/json")
        self.end_headers()
        self.wfile.write(canonical(response))

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--repo",type=Path,required=True)
    p.add_argument("--out",type=Path,required=True)
    args = p.parse_args()
    if args.out.exists():
        p.error("output already exists")
    with tempfile.TemporaryDirectory(prefix="vsec-connectors-") as creds, HTTPServer(("127.0.0.1",0),Handler) as server:
        server.broker = Broker(args.repo,creds,args.out,server.server_port)
        threading.Thread(target=server.serve_forever,daemon=True).start()
        print(json.dumps({"credential_dir":creds,"epoch":server.broker.epoch}),flush=True)
        try:
            for line in sys.stdin:
                if line.strip() == "stop":
                    break
                if line.strip() in RIGHTS:
                    server.broker.revoke(line.strip())
                    print("revoked "+line.strip(),flush=True)
        finally:
            server.shutdown()
