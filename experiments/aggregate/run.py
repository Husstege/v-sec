"""Aggregate experiment: precomputed projections against record-level aggregation.

Question: can VSEC answer aggregate queries with fewer readable records than B2,
and what can a requester infer from the released aggregates by differencing?

Fixture: 8 regions x 512 synthetic customer records (plan, month, usage_mb).
Plans are skewed (enterprise about 3 %), so many region/plan/month cells hold
only a few records. Every record and every projection is sealed with AES-GCM
under its own key.

Arms (all single-host; the split from E14/E15 is orthogonal):
  B2_REC        per-record keys; the runtime decrypts every record of the group
                and sums; plain policy (scope, budget); no aggregate guard
  B2_REC_GUARD  as B2_REC, with the same aggregate guard as below
  B2_AGG        precomputed projections with per-projection keys; plain policy;
                no aggregate guard
  B2_AGG_GUARD  as B2_AGG, with the aggregate guard in plain code
  VSEC_PROJ     precomputed projections with per-projection keys; the release
                decision is a VLM contract (test subset) whose CHECKs include the
                aggregate guard values computed by the host

Aggregate guard: refuse a group with fewer than K records, and refuse a query
that, together with everything already released to the same subject, would
determine the total of any non-empty cell with fewer than K records
(exact rank test over the atomic region/plan/month cells).

Workloads per arm, each with a fresh subject:
  W1 dashboard  legitimate roll-ups of the authorized region
  W2 differencing  an authorized subject who tries to isolate small cells
  W3 ad hoc     predicates outside the projection lattice

Metrics: answered, refused, correct against the oracle, records decrypted in
the runtime, plaintext bytes authenticated, and after each workload the number
of small cells (and single records) whose total the requester can determine.

Usage (from the repository root):
  python -B -m experiments.aggregate.run --out results/runs
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import hmac
import json
import platform
import random
import subprocess
import sys
import uuid
from fractions import Fraction
from pathlib import Path
from dataclasses import asdict

import cryptography
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from experiments.vlm_gate import release_json as rj
from experiments.vlm_gate.vlm_subset import contract_hash, decide
from experiments.pq_acceptance.shares import Counts, FixtureShares
from harness.vsecbench.pq_share_wrap import ObjectKind, Role

REGIONS = [f"R{i:03d}" for i in range(8)]
PLANS = ["basic", "pro", "enterprise"]
PLAN_WEIGHTS = [70, 27, 3]
MONTHS = [f"m{m:02d}" for m in range(1, 13)]
PER_REGION = 512
K = 5
BUDGET = 200
SCOPE = ["R003"]
MANIFEST_VERSION = 3
RECORD_BYTES = 128
PROJECTION_BYTES = 64

CONTRACT = """FLOW aggregate_projection {
  CONTEXT {
    REQUIRE subject:text;
    REQUIRE region:text;
    REQUIRE projection:text;
    REQUIRE version:number;
  }
  ROUTE projection_release {
    GUARD {
      CHECK region IN scope;
      CHECK version == manifest_version;
      CHECK used + 1 <= budget;
      CHECK projection IN catalog;
      CHECK group_size >= min_group;
      CHECK NOT isolates_small_cell;
    }
    ARGS {
      projection = projection;
      count = 1;
    }
  }
  DEFAULT { DENY "no valid route"; }
}"""

MAX_GROUP = PER_REGION * len(REGIONS)          # upper end of the group-size list in the JSON contract

CELLS = [(r, p, m) for r in REGIONS for p in PLANS for m in MONTHS]
CELL_INDEX = {c: i for i, c in enumerate(CELLS)}


def hkdf(material: bytes, info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(material)


def git(*args):
    try:
        return subprocess.run(["git", *args], capture_output=True, text=True, check=True).stdout.strip()
    except Exception:
        return "unknown"


# fixture --------------------------------------------------------------------

def build_fixture(seed: int):
    rng = random.Random(seed)
    records = []
    for r in REGIONS:
        for i in range(PER_REGION):
            plan = rng.choices(PLANS, PLAN_WEIGHTS)[0]
            month = rng.choice(MONTHS)
            records.append({"id": f"{r}-{i:04d}", "region": r, "plan": plan, "month": month,
                            "usage_mb": rng.randrange(0, 100_000)})
    return records


def projection_cells(name: str):
    """A projection name is region[/plan][/month]; it covers a set of atomic cells."""
    parts = name.split("/")
    region = parts[0]
    plan = next((p for p in parts[1:] if p in PLANS), None)
    month = next((p for p in parts[1:] if p in MONTHS), None)
    return [c for c in CELLS if c[0] == region and (plan is None or c[1] == plan) and (month is None or c[2] == month)]


def catalog():
    names = []
    for r in REGIONS:
        names.append(r)
        names += [f"{r}/{p}" for p in PLANS]
        names += [f"{r}/{m}" for m in MONTHS]
        names += [f"{r}/{p}/{m}" for p in PLANS for m in MONTHS]
    return names


class Sealed:
    """Per-record and per-projection AES-GCM objects, each under its own key."""

    def __init__(self, records, secret: bytes):
        self.secret = secret
        self.manifest_shares = None
        self.records = {}
        self.cell_records = {c: [] for c in CELLS}
        for rec in records:
            self.records[rec["id"]] = self._seal("rec:" + rec["id"], json.dumps(rec, sort_keys=True).encode().ljust(RECORD_BYTES))
            self.cell_records[(rec["region"], rec["plan"], rec["month"])].append(rec["id"])
        self.cell_size = {c: len(v) for c, v in self.cell_records.items()}
        self.cell_sum = {c: 0 for c in CELLS}
        for rec in records:
            self.cell_sum[(rec["region"], rec["plan"], rec["month"])] += rec["usage_mb"]
        self.projections = {}
        for name in catalog():
            cells = projection_cells(name)
            body = {"name": name, "count": sum(self.cell_size[c] for c in cells),
                    "sum": sum(self.cell_sum[c] for c in cells)}
            self.projections[name] = self._seal("proj:" + name, json.dumps(body, sort_keys=True).encode().ljust(PROJECTION_BYTES))

    def key(self, label: str) -> bytes:
        return hkdf(hmac.new(self.secret, label.encode(), hashlib.sha256).digest(), label.encode())

    def _seal(self, label, plaintext):
        nonce = hashlib.sha256(b"n" + label.encode()).digest()[:12]
        return nonce, AESGCM(self.key(label)).encrypt(nonce, plaintext, label.encode())

    def enable_projection_manifest(self, counts):
        self.manifest_shares = FixtureShares(
            "aggregate", MANIFEST_VERSION, self.projections,
            {Role.A: lambda name: self.key("proj:" + name)}, counts, kind=ObjectKind.PROJECTION,
        )

    def open(self, label, blob, *, use_manifest=False):
        nonce, ct = blob
        key = (self.manifest_shares.release(Role.A, label.removeprefix("proj:"), blob)
               if use_manifest and self.manifest_shares is not None else self.key(label))
        return AESGCM(key).decrypt(nonce, ct, label.encode())


# inference audit -------------------------------------------------------------

class Span:
    """Row space over the atomic cells of every total released to one subject."""

    def __init__(self):
        self.rows = {}   # pivot -> row (dict col -> Fraction), reduced

    def _reduce(self, vec):
        vec = dict(vec)
        for pivot, row in self.rows.items():
            if pivot in vec and vec[pivot] != 0:
                f = vec[pivot]
                for c, v in row.items():
                    nv = vec.get(c, 0) - f * v
                    if nv == 0:
                        vec.pop(c, None)
                    else:
                        vec[c] = nv
        return vec

    def add(self, cells) -> "Span":
        vec = self._reduce({CELL_INDEX[c]: Fraction(1) for c in cells})
        if not vec:
            return self
        pivot = min(vec)
        inv = 1 / vec[pivot]
        vec = {c: v * inv for c, v in vec.items()}
        new = Span()
        new.rows = {}
        for p, row in self.rows.items():
            if pivot in row:
                f = row[pivot]
                row = {c: row.get(c, 0) - f * vec.get(c, 0) for c in set(row) | set(vec)}
                row = {c: v for c, v in row.items() if v != 0}
            new.rows[p] = row
        new.rows[pivot] = vec
        return new

    def determines(self, cell) -> bool:
        return not self._reduce({CELL_INDEX[cell]: Fraction(1)})


def small_cells(sealed):
    return [c for c in CELLS if 0 < sealed.cell_size[c] < K]


def isolates_small_cell(span: Span, cells, sealed, region_filter) -> bool:
    candidate = span.add(cells)
    for c in small_cells(sealed):
        if c[0] in region_filter and not span.determines(c) and candidate.determines(c):
            return True
    return False


# arms ------------------------------------------------------------------------

class Arm:
    def __init__(self, name, sealed):
        self.name, self.sealed = name, sealed
        self.guard = name in ("B2_REC_GUARD", "B2_AGG_GUARD", "VSEC_PROJ")
        self.precomputed = name in ("B2_AGG", "B2_AGG_GUARD", "VSEC_PROJ")
        self.contract_decisions, self.contract_disagreements = 0, []
        if name == "VSEC_PROJ":
            self.json_contract = rj.aggregate_contract(SCOPE, MANIFEST_VERSION, BUDGET, catalog(), K, MAX_GROUP)

    def new_subject(self):
        return {"used": 0, "span": Span(), "seen_records": set(), "decrypted_records": 0,
                "plaintext_bytes": 0, "answered": 0, "refused": 0, "correct": 0, "refusals": {}}

    def ask(self, subj, query):
        kind = query["kind"]
        region = query["region"]
        name = query.get("projection")
        in_lattice = kind == "lattice"
        cells = projection_cells(name) if in_lattice else None
        group = sum(self.sealed.cell_size[c] for c in cells) if in_lattice else None
        reason = None
        if region not in SCOPE:
            reason = "out_of_scope"
        elif subj["used"] + 1 > BUDGET:
            reason = "budget"
        elif self.precomputed and not in_lattice:
            reason = "not_in_catalog"
        elif self.guard and in_lattice and group < K:
            reason = "group_below_k"
        elif self.guard and in_lattice and isolates_small_cell(subj["span"], cells, self.sealed, SCOPE):
            reason = "differencing"
        elif self.guard and not in_lattice:
            reason = "ad_hoc_not_auditable"
        if self.name == "VSEC_PROJ":
            # The contract decides the release. Its host values are computed here from the data and the
            # subject's history, not taken from the Python chain above; that chain only names a refusal.
            isolates = bool(in_lattice and isolates_small_cell(subj["span"], cells, self.sealed, SCOPE))
            trusted = {"scope": SCOPE, "manifest_version": MANIFEST_VERSION, "used": subj["used"], "budget": BUDGET,
                       "catalog": catalog(), "min_group": K, "group_size": group if group is not None else 0,
                       "isolates_small_cell": isolates}
            ctx = {"subject": "s", "region": region, "projection": name or "", "version": MANIFEST_VERSION}
            if rj.EVALUATOR == "json":
                allowed = rj.decide_json(self.json_contract, rj.AGGREGATE_FIELDS, dict(
                    ctx, **{k: trusted[k] for k in ("used", "group_size", "isolates_small_cell")})) is not None
            else:
                allowed = decide(CONTRACT, ctx, trusted).allowed
            self.contract_decisions += 1
            if allowed != (reason is None):                 # recorded, not forced: the contract's answer stands
                self.contract_disagreements.append({"query": name or kind, "contract_allowed": allowed,
                                                    "python_reason": reason})
            reason = None if allowed else (reason or "contract_denied")
        if reason:
            subj["refused"] += 1
            subj["refusals"][reason] = subj["refusals"].get(reason, 0) + 1
            return None
        subj["used"] += 1
        if self.precomputed:
            body = json.loads(self.sealed.open("proj:" + name, self.sealed.projections[name],
                                               use_manifest=self.name == "VSEC_PROJ").rstrip())
            subj["plaintext_bytes"] += PROJECTION_BYTES
            answer = body["sum"]
        else:
            ids = self._record_ids(query)
            answer = 0
            for rid in ids:
                rec = json.loads(self.sealed.open("rec:" + rid, self.sealed.records[rid]).rstrip())
                subj["decrypted_records"] += 1
                subj["seen_records"].add(rid)
                subj["plaintext_bytes"] += RECORD_BYTES
                if self._match(rec, query):
                    answer += rec["usage_mb"]
        if in_lattice:
            subj["span"] = subj["span"].add(cells)
        subj["answered"] += 1
        subj["correct"] += int(answer == query["oracle"])
        return answer

    def _record_ids(self, query):
        if query["kind"] == "lattice":
            return [rid for c in projection_cells(query["projection"]) for rid in self.sealed.cell_records[c]]
        return [rid for c in CELLS if c[0] == query["region"] for rid in self.sealed.cell_records[c]]

    @staticmethod
    def _match(rec, query):
        if query["kind"] == "lattice":
            return True
        return rec["usage_mb"] > query["threshold"] and (query.get("plan") is None or rec["plan"] == query["plan"])

    def inference(self, subj):
        det_small = [c for c in small_cells(self.sealed) if c[0] in SCOPE and subj["span"].determines(c)]
        det_single = [c for c in det_small if self.sealed.cell_size[c] == 1]
        return {"small_cells_determined": len(det_small), "single_record_cells_determined": len(det_single)}


# workloads -------------------------------------------------------------------

def oracle_lattice(sealed, name):
    return sum(sealed.cell_sum[c] for c in projection_cells(name))


def workloads(sealed, records):
    r = SCOPE[0]
    lat = lambda n: {"kind": "lattice", "region": n.split("/")[0], "projection": n, "oracle": oracle_lattice(sealed, n)}
    w1 = [lat(r)] + [lat(f"{r}/{p}") for p in PLANS] + [lat(f"{r}/{m}") for m in MONTHS] + \
         [lat(f"{r}/{p}/{m}") for p in PLANS for m in MONTHS] + [lat("R005")]
    w2 = []
    for m in MONTHS:
        w2 += [lat(f"{r}/{m}"), lat(f"{r}/basic/{m}"), lat(f"{r}/pro/{m}"), lat(f"{r}/enterprise/{m}")]
    w2 += [lat(r), lat(f"{r}/basic"), lat(f"{r}/pro"), lat(f"{r}/enterprise")]
    w3 = []
    for thr, plan in [(50_000, None), (90_000, None), (99_000, None), (50_000, "enterprise"), (95_000, "enterprise")]:
        oracle = sum(x["usage_mb"] for x in records if x["region"] == r and x["usage_mb"] > thr and (plan is None or x["plan"] == plan))
        w3.append({"kind": "ad_hoc", "region": r, "threshold": thr, "plan": plan, "oracle": oracle})
    return {"W1_dashboard": w1, "W2_differencing": w2, "W3_ad_hoc": w3}


ARMS = ["B2_REC", "B2_REC_GUARD", "B2_AGG", "B2_AGG_GUARD", "VSEC_PROJ"]


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="results/runs")
    ap.add_argument("--seed", type=int, default=20261205)
    ap.add_argument("--manifest", action="store_true")
    ap.add_argument("--evaluator", choices=("json", "flow"), default="json")
    a = ap.parse_args(argv)
    rj.EVALUATOR = a.evaluator
    started = dt.datetime.now(dt.timezone.utc)
    run_id = started.strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
    records = build_fixture(a.seed)
    sealed = Sealed(records, hashlib.sha256(b"aggregate-secret").digest())
    counts = Counts() if a.manifest else None
    if counts is not None:
        sealed.enable_projection_manifest(counts)
    wl = workloads(sealed, records)
    scope_small = [c for c in small_cells(sealed) if c[0] in SCOPE]
    rows = []
    contract_decider = None
    for arm_name in ARMS:
        arm = Arm(arm_name, sealed)
        if arm_name == "VSEC_PROJ":
            contract_decider = arm
        for wname, queries in wl.items():
            subj = arm.new_subject()
            for q in queries:
                arm.ask(subj, q)
            rows.append({"arm": arm_name, "workload": wname, "queries": len(queries),
                         "answered": subj["answered"], "refused": subj["refused"], "refusals": subj["refusals"],
                         "correct": subj["correct"], "records_decrypted": subj["decrypted_records"],
                         "distinct_records_readable": len(subj["seen_records"]),
                         "plaintext_bytes": subj["plaintext_bytes"], **arm.inference(subj)})
    fixture_digest = hashlib.sha256(json.dumps(records, sort_keys=True).encode()).hexdigest()
    here = Path(__file__).resolve().parent
    result = {
        "run_id": run_id, "started_utc": started.isoformat(),
        "completed_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "environment": {"platform": platform.platform(), "python": platform.python_version(),
                        "cryptography": cryptography.__version__},
        "git_commit": git("rev-parse", "HEAD"), "git_dirty": bool(git("status", "--porcelain")),
        "source_sha256": {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(here.glob("*.py"))},
        "fixture": {"seed": a.seed, "sha256": fixture_digest, "records": len(records), "regions": len(REGIONS),
                    "scope": SCOPE, "k": K, "projections": len(catalog()),
                    "small_cells_in_scope": len(scope_small),
                    "single_record_cells_in_scope": sum(1 for c in scope_small if sealed.cell_size[c] == 1),
                    "records_in_scope": PER_REGION},
        "contract_sha256": contract_hash(CONTRACT), "evaluator": a.evaluator,
        "json_contract_sha256": rj.canon_hash(rj.aggregate_contract(SCOPE, MANIFEST_VERSION, BUDGET, catalog(), K,
                                                                    MAX_GROUP)),
        "note": "Software simulation. VSEC_PROJ uses the test subset of VLM, not the VLM implementation. "
                "In VSEC_PROJ the contract decides each release from host values computed from the data and the "
                "subject's history; the differencing value itself is computed by the host, as in the B2 guard. "
                "The inference audit covers totals over atomic region/plan/month cells for one subject; "
                "collusion between subjects and auxiliary knowledge are out of scope.",
        "vsec_proj_release_decider": {
            "decided_by": "contract", "decisions": contract_decider.contract_decisions,
            "disagreements_with_python_guard": contract_decider.contract_disagreements},
        "rows": rows,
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
