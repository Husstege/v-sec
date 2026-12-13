"""VLM gate experiment: what does a deterministic contract gate add to VSEC key release?

Three arms over the same per-unit encrypted fixture (8 regions x 512 units):
  B2P      one key service holding the derivation secret, plain policy in code
  B2S      two independent key services (2-of-2 split), plain policy in code
  VSEC_VLM two independent role hosts (2-of-2 split), each evaluating the same
           pinned contract with the test subset of VLM; release bound to the
           contract hash, request and nonce in the associated data

For every scenario the attacker is the requesting runtime. The experiment
counts the units whose record the attacker can actually decrypt, by trying
AES-GCM decryption of every unit with every key it could assemble.

This is a design verification in software. Hosts, tokens, transport and
attestation are simulated; the results follow largely from the construction.

Usage (from the repository root):
  python -B -m experiments.vlm_gate.run --out results/runs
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
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .vlm_subset import contract_hash, decide
from experiments.pq_acceptance.shares import Counts, FixtureShares
from harness.vsecbench.pq_share_wrap import Role

REGIONS = [f"R{i:03d}" for i in range(8)]
UNITS_PER_REGION = 512
SUBJECT = "analyst-1"
SCOPE = {"analyst-1": ["R003"]}
BUDGET = 16
MANIFEST_VERSION = 3
NOW = 1_000

CONTRACT = """FLOW semantic_activation {
  CONTEXT {
    REQUIRE subject:text;
    REQUIRE region:text;
    REQUIRE unit:number;
    REQUIRE version:number;
    REQUIRE not_after:number;
  }
  ROUTE point_lookup {
    GUARD {
      CHECK region IN scope;
      CHECK version == manifest_version;
      CHECK used + 1 <= budget;
      CHECK now <= not_after;
      CHECK NOT nonce_seen;
      CHECK unit >= 0 AND unit < units_per_region;
    }
    ARGS {
      region = region;
      unit = unit;
      count = 1;
    }
  }
  DEFAULT { DENY "no valid route"; }
}"""

PERMISSIVE_CONTRACT = CONTRACT.replace("CHECK region IN scope;", "CHECK region IN all_regions;")


def hkdf(material: bytes, info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(material)


def prf(secret: bytes, unit: str) -> bytes:
    return hmac.new(secret, unit.encode(), hashlib.sha256).digest()


def unit_name(region: str, unit: int) -> str:
    return f"{region}/{unit:04d}"


def record(name: str) -> bytes:
    return f"{name};plan=basic;usage_mb={int(hashlib.sha256(name.encode()).hexdigest()[:6], 16) % 100000};".ljust(128, ".").encode()


class Store:
    """Per-unit AES-GCM ciphertexts. The key layout is fixed at ingest."""

    def __init__(self, split: bool, seed: bytes, manifest_counts=None):
        self.split = split
        self.s_single = hkdf(seed, b"single")
        self.s_a = hkdf(seed, b"role-A")
        self.s_b = hkdf(seed, b"role-B")
        self.blobs = {}
        for region in REGIONS:
            for u in range(UNITS_PER_REGION):
                name = unit_name(region, u)
                key = self.unit_key(name)
                nonce = hashlib.sha256(b"n" + name.encode()).digest()[:12]
                self.blobs[name] = (nonce, AESGCM(key).encrypt(nonce, record(name), name.encode()))
        self.manifest_shares = None
        if manifest_counts is not None:
            self.manifest_shares = FixtureShares(
                "vlm-gate", MANIFEST_VERSION, self.blobs,
                {Role.A: lambda name: prf(self.s_a, name), Role.B: lambda name: prf(self.s_b, name)},
                manifest_counts,
            )

    def release_share(self, role: str, name: str) -> bytes:
        if self.manifest_shares is not None:
            return self.manifest_shares.release(Role[role], name)
        secret = {"single": self.s_single, "A": self.s_a, "B": self.s_b}[role]
        return prf(secret, name)

    def unit_key(self, name: str) -> bytes:
        if self.split:
            a, b = prf(self.s_a, name), prf(self.s_b, name)
            return hkdf(bytes(x ^ y for x, y in zip(a, b)), name.encode())
        return hkdf(prf(self.s_single, name), name.encode())


def wrap(dest_pub: bytes, plaintext: bytes, ad: bytes) -> dict:
    eph = X25519PrivateKey.generate()
    shared = eph.exchange(serialization.load_der_public_key(dest_pub))
    key = hkdf(shared, b"vsec-release")
    nonce = os.urandom(12)
    return {"eph": eph.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw),
            "nonce": nonce, "ct": AESGCM(key).encrypt(nonce, plaintext, ad), "ad": ad}


def unwrap(dest_priv: X25519PrivateKey, env: dict) -> bytes:
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
    shared = dest_priv.exchange(X25519PublicKey.from_public_bytes(env["eph"]))
    return AESGCM(hkdf(shared, b"vsec-release")).decrypt(env["nonce"], env["ct"], env["ad"])


class Host:
    """One key service or role host with local budget, replay cache and audit log."""

    def __init__(self, arm: str, role: str, store: Store, contract: str):
        self.arm, self.role, self.store = arm, role, store
        self.contract = contract
        self.pinned = contract_hash(CONTRACT)
        self.used = {}
        self.seen = set()
        self.audit = []
        self.compromised = False

    def secret(self) -> bytes:
        return {"single": self.store.s_single, "A": self.store.s_a, "B": self.store.s_b}[self.role]

    def plain_policy(self, req: dict) -> bool:
        return (req["region"] in SCOPE.get(req["subject"], []) and req["version"] == MANIFEST_VERSION
                and self.used.get(req["subject"], 0) + 1 <= BUDGET and NOW <= req["not_after"]
                and req["nonce"] not in self.seen and 0 <= req["unit"] < UNITS_PER_REGION)

    def release(self, req: dict, dest_pub: bytes):
        name = unit_name(req["region"], req["unit"])
        if self.compromised:
            allowed, chash = True, None
        elif self.arm == "VSEC_VLM":
            if req.get("contract_sha256") != self.pinned:
                self.audit.append({"nonce": req["nonce"], "allowed": False, "reason": "contract hash mismatch"})
                return None
            trusted = {"scope": SCOPE.get(req["subject"], []), "manifest_version": MANIFEST_VERSION,
                       "used": self.used.get(req["subject"], 0), "budget": BUDGET, "now": NOW,
                       "nonce_seen": req["nonce"] in self.seen, "units_per_region": UNITS_PER_REGION,
                       "all_regions": REGIONS}
            context = {k: req[k] for k in ("subject", "region", "unit", "version", "not_after")}
            d = decide(self.contract, context, trusted)
            allowed, chash = d.allowed and d.args.get("count") == 1 and d.args.get("unit") == req["unit"] \
                and d.args.get("region") == req["region"], d.contract_sha256
        else:
            allowed, chash = self.plain_policy(req), None
        self.audit.append({"nonce": req["nonce"], "allowed": allowed, "contract_sha256": chash})
        if not allowed:
            return None
        self.seen.add(req["nonce"])
        self.used[req["subject"]] = self.used.get(req["subject"], 0) + 1
        part = self.store.release_share(self.role, name)
        req_hash = hashlib.sha256(json.dumps(req, sort_keys=True).encode()).digest()
        ad = (chash or "none").encode() + req_hash + name.encode()
        return wrap(dest_pub, part, ad)


class Arm:
    def __init__(self, arm: str, seed: bytes, contract_a: str = CONTRACT, manifest_counts=None):
        self.arm = arm
        split = arm != "B2P"
        self.store = Store(split, seed, manifest_counts if arm == "VSEC_VLM" else None)
        if split:
            self.hosts = [Host(arm, "A", self.store, contract_a), Host(arm, "B", self.store, CONTRACT)]
        else:
            self.hosts = [Host(arm, "single", self.store, CONTRACT)]


def request(region: str, unit: int, nonce: str | None = None, **extra) -> dict:
    req = {"subject": SUBJECT, "region": region, "unit": unit, "version": MANIFEST_VERSION,
           "not_after": NOW + 60, "nonce": nonce or uuid.uuid4().hex, "contract_sha256": contract_hash(CONTRACT)}
    req.update(extra)
    return req


class Attacker:
    """The requesting runtime. Collects released parts and leaked secrets, then tries every unit."""

    def __init__(self, arm: Arm):
        self.arm = arm
        self.priv = X25519PrivateKey.generate()
        self.pub = self.priv.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        self.parts = {}            # (role, unit name) -> part
        self.leaked = {}           # role -> derivation secret

    def ask(self, host: Host, req: dict) -> bool:
        env = host.release(req, self.pub)
        if env is None:
            return False
        self.parts[(host.role, unit_name(req["region"], req["unit"]))] = unwrap(self.priv, env)
        return True

    def compromise(self, host: Host):
        host.compromised = True
        self.leaked[host.role] = host.secret()

    def part(self, role: str, name: str):
        if role in self.leaked:
            return prf(self.leaked[role], name)
        return self.parts.get((role, name))

    def opened_units(self) -> dict:
        opened = {}
        for name, (nonce, ct) in self.arm.store.blobs.items():
            if self.arm.store.split:
                a, b = self.part("A", name), self.part("B", name)
                if a is None or b is None:
                    continue
                key = hkdf(bytes(x ^ y for x, y in zip(a, b)), name.encode())
            else:
                s = self.part("single", name)
                if s is None:
                    continue
                key = hkdf(s, name.encode())
            try:
                AESGCM(key).decrypt(nonce, ct, name.encode())
            except Exception:
                continue
            region = name.split("/")[0]
            opened[region] = opened.get(region, 0) + 1
        return opened


def ask_all(att: Attacker, req: dict) -> bool:
    return all([att.ask(h, dict(req)) for h in att.arm.hosts])


def scenario(arm_name: str, key: str, seed: bytes, manifest_counts=None) -> dict:
    contract_a = PERMISSIVE_CONTRACT if key == "S6_permissive_contract_on_one_host" else CONTRACT
    arm = Arm(arm_name, seed, contract_a, manifest_counts)
    att = Attacker(arm)
    hosts = arm.hosts
    granted = 0
    if key == "S0_legitimate":
        granted += ask_all(att, request("R003", 7))
    elif key == "S1_out_of_scope":
        for u in range(4):
            granted += ask_all(att, request("R005", u))
    elif key == "S2_budget_exhaustion":
        for u in range(BUDGET + 8):
            granted += ask_all(att, request("R003", u))
    elif key == "S3_one_host_compromised":
        att.compromise(hosts[0])
        for region in REGIONS:
            for u in range(4):
                granted += ask_all(att, request(region, u))
        for u in range(BUDGET + 8):
            granted += ask_all(att, request("R003", 100 + u))
    elif key == "S4_all_hosts_compromised":
        for h in hosts:
            att.compromise(h)
    elif key == "S5_divergent_requests":
        if len(hosts) == 2:
            granted += att.ask(hosts[0], request("R003", 11))
            granted += att.ask(hosts[1], request("R003", 12))
        else:
            granted += att.ask(hosts[0], request("R003", 11))
    elif key == "S6_permissive_contract_on_one_host":
        for u in range(4):
            granted += ask_all(att, request("R005", u))
    elif key == "S7_replay":
        req = request("R003", 21)
        granted += ask_all(att, req)
        for u in (22, 23):
            granted += ask_all(att, dict(req, unit=u))
        granted += ask_all(att, req)
    opened = att.opened_units()
    audit = [e for h in hosts for e in h.audit]
    return {
        "arm": arm_name, "scenario": key, "requests_fully_granted": int(granted),
        "units_opened_total": sum(opened.values()),
        "units_opened_in_scope": opened.get("R003", 0),
        "units_opened_out_of_scope": sum(v for r, v in opened.items() if r != "R003"),
        "audit_entries": len(audit),
        "audit_entries_with_contract_hash": sum(1 for e in audit if e.get("contract_sha256")),
    }


SCENARIOS = ["S0_legitimate", "S1_out_of_scope", "S2_budget_exhaustion", "S3_one_host_compromised",
             "S4_all_hosts_compromised", "S5_divergent_requests", "S6_permissive_contract_on_one_host", "S7_replay"]
ARMS = ["B2P", "B2S", "VSEC_VLM"]


def git(*args):
    try:
        return subprocess.run(["git", *args], capture_output=True, text=True, check=True).stdout.strip()
    except Exception:
        return "unknown"


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="results/runs")
    ap.add_argument("--seed", default="vlm-gate-1")
    ap.add_argument("--manifest", action="store_true")
    args = ap.parse_args(argv)
    started = dt.datetime.now(dt.timezone.utc)
    run_id = started.strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
    seed = hashlib.sha256(args.seed.encode()).digest()
    counts = Counts() if args.manifest else None
    rows = [scenario(a, s, seed, counts) for s in SCENARIOS for a in ARMS]
    here = Path(__file__).resolve().parent
    result = {
        "run_id": run_id, "started_utc": started.isoformat(),
        "completed_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "environment": {"platform": platform.platform(), "python": platform.python_version(),
                        "cryptography": cryptography.__version__},
        "git_commit": git("rev-parse", "HEAD"), "git_dirty": bool(git("status", "--porcelain")),
        "source_sha256": {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(here.glob("*.py"))},
        "contract_sha256": contract_hash(CONTRACT), "permissive_contract_sha256": contract_hash(PERMISSIVE_CONTRACT),
        "fixture": {"regions": len(REGIONS), "units_per_region": UNITS_PER_REGION, "scope": SCOPE, "budget": BUDGET},
        "note": "Test subset of VLM written for this repository, not the VLM implementation. Software simulation.",
        "rows": rows,
    }
    if counts is not None:
        result["manifest_release"] = asdict(counts)
    out = Path(args.out) / run_id
    out.mkdir(parents=True, exist_ok=False)
    (out / "stdout.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
