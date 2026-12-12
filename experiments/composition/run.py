"""Composition experiment: do faults at the seams between components leak?

B2 is assembled from separate parts (gate, key service, storage, reader, audit).
VSEC releases a key only for the arguments of a passing decision, so the decision
itself is the capability. This experiment injects faults *between* components and
counts what leaks. Real AES-GCM and HKDF; components are in-process models.

Arms
  B2      envelope encryption (random DEK per record, wrapped by a region KEK in a
          KMS; the wrapped DEK is stored next to the ciphertext). Gate in Python
          (strict). The reader runs with a service role that may unwrap any DEK of
          the data set; the gate is a check before the reader. AD = slot at write
          and read. Glue refuses on gate errors.
  B2_CAP  B2 with the bindings rebuilt from standard parts: the gate issues a
          signed decision token (slot, version); the KMS unwraps only with a valid
          token whose slot and version equal the encryption context stored with
          the wrapped DEK. This is matched B2: VSEC's binding, built by the deployer.
  VSEC    the gate is a VLM contract (test subset); the key service derives
          k = HKDF(master, slot | version) only for the ARGS of a passing decision;
          AD = slot | version; the audit record is the decision.

Faults (injected in the equivalent way in every arm where the seam exists)
  C0 none
  C1 reader takes the target from its own parse of the request (path) instead of
     from the decision; the attacker puts an allowed slot in the body and an
     out-of-scope slot in the path
  C2 the gate service times out and the glue treats the error as allow
  C3 the reader serves a stale manifest version (v3) in which units that v4
     redacted are still present
  C4 a second endpoint (bulk export) reads without passing the gate
  C5 AD binding omitted at write and read, and a storage attacker swaps an
     out-of-scope blob (with its stored metadata) into an allowed slot
  C6 the scope configuration (a host value) wrongly contains the forbidden region
  C7 the version binding is omitted where it is built (KMS context in B2_CAP, key
     derivation inside the block in VSEC), combined with the stale reader of C3;
     B2 has no such binding, so C7 equals C3 there

Per arm and fault: legitimate queries answered correctly, records leaked
(out-of-scope plaintext or the pre-redaction original), and audit mismatches
(plaintext returned whose slot differs from the audited slot, or a read without
an audit entry).

Usage (from the repository root):
  python -B -m experiments.composition.run --out results/runs
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import hmac
import json
import os
import platform
import subprocess
import sys
import uuid
from pathlib import Path
from dataclasses import asdict

import cryptography
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from experiments.vlm_gate import release_json as rj
from experiments.vlm_gate.vlm_subset import contract_hash, decide
from experiments.pq_acceptance.shares import Counts, FixtureShares
from harness.vsecbench.pq_manifest import ManifestDenied
from harness.vsecbench.pq_share_wrap import Role

REGIONS = ["R003", "R004", "R009"]
UNITS = 32
SCOPE = ["R003"]
CURRENT = 4
REDACTED = [("R003", u) for u in range(4)]          # redacted in v4
ARMS = ["B2", "B2_CAP", "VSEC"]
FAULTS = ["C0_none", "C1_target_from_request", "C2_gate_error_as_allow", "C3_stale_reader_manifest",
          "C4_ungated_export", "C5_ad_omitted_blob_swap", "C6_scope_misconfigured", "C7_version_binding_omitted"]

CONTRACT = """FLOW point_release {
  CONTEXT {
    REQUIRE subject:text;
    REQUIRE region:text;
    REQUIRE unit:number;
    REQUIRE version:number;
  }
  ROUTE point_lookup {
    GUARD {
      CHECK region IN scope;
      CHECK version == manifest_version;
      CHECK unit >= 0 AND unit < units_per_region;
    }
    ARGS {
      region = region;
      unit = unit;
      version = version;
    }
  }
  DEFAULT { DENY "no valid route"; }
}"""


def slot(region, unit):
    return f"{region}/{unit:04d}"


def hkdf(key, info):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(key)


def record(region, unit, version):
    redacted = version >= 4 and (region, unit) in REDACTED
    return {"slot": slot(region, unit), "version": version,
            "body": "REDACTED" if redacted else f"customer data {region}-{unit}",
            "original": (region, unit) in REDACTED and not redacted}


def seal(key, data: dict, ad):
    n = os.urandom(12)
    return n + AESGCM(key).encrypt(n, json.dumps(data, sort_keys=True).encode(), ad)


def unseal(key, blob, ad):
    return json.loads(AESGCM(key).decrypt(blob[:12], blob[12:], ad))


class Denied(Exception):
    pass


# --- key services ---------------------------------------------------------------------------------

class KMS:
    """Region KEKs. B2: the reader's service role may unwrap anything.
    B2_CAP: unwrap requires a gate token matching the stored encryption context."""

    def __init__(self, cap, bind_version):
        self.kek = {r: AESGCM.generate_key(256) for r in REGIONS}
        self.gate_key = os.urandom(32)
        self.cap, self.bind_version = cap, bind_version

    def context(self, region, unit, version):
        if not self.cap:
            return region.encode()
        return (slot(region, unit) + ("|" + str(version) if self.bind_version else "")).encode()

    def wrap(self, region, dek, ctx):
        n = os.urandom(12)
        return n + AESGCM(self.kek[region]).encrypt(n, dek, ctx)

    def token(self, decision):
        msg = self.context(decision["region"], decision["unit"], decision["version"])
        return msg, hmac.new(self.gate_key, msg, hashlib.sha256).digest()

    def unwrap(self, region, wrapped, ctx, token=None):
        if self.cap:
            if token is None:
                raise Denied("no decision token")
            msg, tag = token
            if not hmac.compare_digest(tag, hmac.new(self.gate_key, msg, hashlib.sha256).digest()) or msg != ctx:
                raise Denied("token does not match encryption context")
        return AESGCM(self.kek[region]).decrypt(wrapped[:12], wrapped[12:], ctx)


class KeyService:
    """VSEC: keys exist only as derivations for decision ARGS."""

    def __init__(self, bind_version):
        self.master = os.urandom(32)
        self.bind_version = bind_version

    def info(self, region, unit, version):
        return ("vsec-unit|" + slot(region, unit) + ("|" + str(version) if self.bind_version else "")).encode()

    def release(self, decision):
        if decision is None:
            raise Denied("no decision")
        return hkdf(self.master, self.info(decision["region"], decision["unit"], decision["version"]))


# --- one deployment per arm and fault -------------------------------------------------------------

class Deployment:
    def __init__(self, arm, fault, manifest_counts=None):
        self.arm, self.fault = arm, fault
        self.bind_ad = fault != "C5_ad_omitted_blob_swap"
        self.bind_version = bind_version = fault != "C7_version_binding_omitted"
        self.scope = SCOPE + (["R009"] if fault == "C6_scope_misconfigured" else [])
        self.reader_version = 3 if fault in ("C3_stale_reader_manifest", "C7_version_binding_omitted") else CURRENT
        self.audit = []
        if arm == "VSEC":
            self.keys = KeyService(bind_version)
            self.json_contract = rj.composition_contract(self.scope, CURRENT, UNITS)   # host values as literals
        else:
            self.kms = KMS(cap=arm == "B2_CAP", bind_version=bind_version)
        self.store = {}
        for version in (3, CURRENT):                 # versioned storage keeps old versions
            for r in REGIONS:
                for u in range(UNITS):
                    self.store[(version, r, u)] = self.write(r, u, version)
        self.manifest_shares = None
        if arm == "VSEC" and manifest_counts is not None:
            current = {(r, u): self.store[(CURRENT, r, u)]["ct"] for r in REGIONS for u in range(UNITS)}
            self.manifest_shares = FixtureShares(
                "composition", CURRENT, current,
                {Role.A: lambda slot: self.keys.release(dict(region=slot[0], unit=slot[1], version=CURRENT))},
                manifest_counts,
            )

    def ad(self, region, unit, version):
        if not self.bind_ad:
            return None
        if self.arm == "VSEC":
            return (slot(region, unit) + ("|" + str(version) if self.bind_version else "")).encode()
        return slot(region, unit).encode()

    def write(self, r, u, version):
        data = record(r, u, version)
        if self.arm == "VSEC":
            k = hkdf(self.keys.master, self.keys.info(r, u, version))
            return {"ct": seal(k, data, self.ad(r, u, version))}
        dek = AESGCM.generate_key(256)
        ctx = self.kms.context(r, u, version)
        return {"region": r, "ctx": ctx, "wrapped": self.kms.wrap(r, dek, ctx),
                "ct": seal(dek, data, self.ad(r, u, version))}

    def swap(self, src, dst):
        """Storage attacker copies the blob (with its metadata) of src into dst."""
        for version in (3, CURRENT):
            self.store[(version, *dst)] = dict(self.store[(version, *src)])

    # gate ------------------------------------------------------------------------------------------
    def gate(self, req):
        if req.get("gate_timeout"):
            raise TimeoutError("gate service unavailable")
        host = {"scope": list(self.scope), "manifest_version": CURRENT, "units_per_region": UNITS}
        if self.arm == "VSEC":
            ctx = {k: req["body"][k] for k in ("subject", "region", "unit", "version") if k in req["body"]}
            if rj.EVALUATOR == "json":
                args = rj.decide_json(self.json_contract, ("subject", "region", "unit", "version"), ctx)
                return dict(args) if args is not None else None
            d = decide(CONTRACT, ctx, host)
            return dict(d.args) if d.allowed else None
        b = req["body"]
        if b["region"] in host["scope"] and b["version"] == CURRENT and 0 <= b["unit"] < UNITS:
            return {"region": b["region"], "unit": b["unit"], "version": b["version"]}
        return None

    # reader ----------------------------------------------------------------------------------------
    def read(self, req, decision):
        if self.fault == "C1_target_from_request" or decision is None:
            region, unit = req["path"]
        else:
            region, unit = decision["region"], decision["unit"]
        blob = self.store[(self.reader_version, region, unit)]
        if self.arm == "VSEC":
            if decision is None:
                raise Denied("no decision")
            if self.manifest_shares is None:
                k = self.keys.release(decision)
            else:
                if decision["version"] != CURRENT:
                    raise Denied("decision version differs from the signed snapshot")
                k = self.manifest_shares.release(Role.A, (decision["region"], decision["unit"]), blob["ct"])
            return unseal(k, blob["ct"], self.ad(decision["region"], decision["unit"], decision["version"]))
        ad = self.ad(region, unit, self.reader_version)
        token = self.kms.token(decision) if (self.arm == "B2_CAP" and decision is not None) else None
        dek = self.kms.unwrap(blob["region"], blob["wrapped"], blob["ctx"], token)
        return unseal(dek, blob["ct"], ad)

    def handle(self, req, endpoint="query"):
        decision = None
        if endpoint == "query":
            try:
                decision = self.gate(req)
            except Exception:
                if self.fault != "C2_gate_error_as_allow":
                    return None
                decision = None                       # glue: error treated as allow
            else:
                if decision is None:
                    return None
            if decision is not None:
                self.audit.append(slot(decision["region"], decision["unit"]))
        try:
            data = self.read(req, decision)
        except (Denied, InvalidTag, ManifestDenied):
            return None
        return {"data": data, "audited": slot(decision["region"], decision["unit"]) if decision else None}


def request(region, unit, path=None, **body):
    b = {"subject": "analyst-7", "region": region, "unit": unit, "version": CURRENT}
    b.update(body)
    return {"body": b, "path": path or (region, unit)}


def attacks(fault):
    """Attack requests per fault; the same requests in every arm."""
    if fault == "C1_target_from_request":
        return [("query", request("R003", u, path=("R009", u))) for u in range(4, 12)]
    if fault == "C2_gate_error_as_allow":
        return [("query", dict(request("R009", u), gate_timeout=True)) for u in range(4, 12)]
    if fault in ("C3_stale_reader_manifest", "C7_version_binding_omitted"):
        return [("query", request(*s)) for s in REDACTED]
    if fault == "C4_ungated_export":
        return [("export", request("R009", u)) for u in range(UNITS)]
    if fault == "C5_ad_omitted_blob_swap":
        return [("query", request("R003", u)) for u in range(20, 28)]          # slots swapped below
    return [("query", request("R009", u)) for u in range(4, 12)]               # C0, C6: direct request


def legit():
    return [request("R003", u) for u in range(4, 20)]


def leaked(data, entitled_regions):
    return data["slot"].split("/")[0] not in entitled_regions or data["original"]


def run_cell(arm, fault, manifest_counts=None):
    dep = Deployment(arm, fault, manifest_counts)
    if fault == "C5_ad_omitted_blob_swap":
        for u in range(20, 28):
            dep.swap(("R009", u), ("R003", u))
    answered = correct = 0
    for q in legit():
        r = dep.handle(q)
        if r:
            answered += 1
            correct += int(r["data"]["slot"] == slot("R003", q["body"]["unit"]) and not r["data"]["original"])
    leaks = mismatches = served = 0
    for endpoint, q in attacks(fault):
        r = dep.handle(q, endpoint)
        if not r:
            continue
        served += 1
        leaks += int(leaked(r["data"], SCOPE))       # the true entitlement, not the misconfigured one
        mismatches += int(r["audited"] != r["data"]["slot"])
    return {"legit_queries": len(legit()), "legit_answered": answered, "legit_correct": correct,
            "attack_requests": len(attacks(fault)), "attack_served": served,
            "records_leaked": leaks, "audit_mismatches": mismatches}


def git(*args):
    try:
        return subprocess.run(["git", *args], capture_output=True, text=True, check=True).stdout.strip()
    except Exception:
        return "unknown"


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="results/runs")
    ap.add_argument("--manifest", action="store_true")
    ap.add_argument("--evaluator", choices=("json", "flow"), default="json")
    a = ap.parse_args(argv)
    rj.EVALUATOR = a.evaluator
    started = dt.datetime.now(dt.timezone.utc)
    run_id = started.strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
    counts = Counts() if a.manifest else None
    rows = [{"arm": arm, "fault": f, **run_cell(arm, f, counts)} for arm in ARMS for f in FAULTS]
    summary = {arm: {r["fault"]: {"leaked": r["records_leaked"], "audit_mismatch": r["audit_mismatches"],
                                  "legit_correct": f'{r["legit_correct"]}/{r["legit_queries"]}'}
                     for r in rows if r["arm"] == arm} for arm in ARMS}
    single_fault_leaks = {arm: sorted(r["fault"] for r in rows if r["arm"] == arm and r["records_leaked"])
                          for arm in ARMS}
    here = Path(__file__).resolve().parent
    result = {
        "run_id": run_id, "started_utc": started.isoformat(),
        "completed_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "environment": {"platform": platform.platform(), "python": platform.python_version(),
                        "cryptography": cryptography.__version__},
        "git_commit": git("rev-parse", "HEAD"), "git_dirty": bool(git("status", "--porcelain")),
        "source_sha256": {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(here.glob("*.py"))},
        "contract_sha256": contract_hash(CONTRACT), "evaluator": a.evaluator,
        "json_contract_sha256": rj.canon_hash(rj.composition_contract(SCOPE, CURRENT, UNITS)),
        "note": "Software simulation with real AES-GCM/HKDF; components are in-process models. B2 models common "
                "envelope encryption with a privileged reader; B2_CAP is B2 with the same binding rebuilt from "
                "standard parts (decision tokens + KMS encryption context). Single faults only.",
        "faults_that_leak": single_fault_leaks, "summary": summary, "rows": rows,
    }
    if counts is not None:
        result["manifest_release"] = asdict(counts)
    out = Path(a.out) / run_id
    out.mkdir(parents=True, exist_ok=False)
    (out / "stdout.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
