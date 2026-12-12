"""Manifest rollback after a restart of the role host (E32).

A data set has three manifest versions. Version 1 still contains a unit that
version 2 redacted, so releasing a version-1 share after version 2 is a rollback
that exposes redacted data. Latest-version assertions overlap in time, as with
any assertion that has a validity interval: v1 [10, 100), v2 [50, 200),
v3 [150, 300). The publisher announces each version to the version witness.

Arms
  IN_MEMORY   ManifestRelease (E24): highest version in process memory
  PERSISTENT  highest version in a state file of the role host
  WITNESSED   highest version held by a separate version witness, checked with a
              fresh ML-DSA-65 statement at the first acceptance after a start and
              whenever a different manifest is offered

Scenarios (a restart creates a new verifier; files and the witness remain)
  R1 no restart: v2 accepted, then v1 offered (now 60)
  R2 restart, then v1 offered (now 60, inside v1's validity)
  R3 restart with the state file restored from a backup taken while v1 was current
  R4 restart with the host clock set back to 20 (only v1's assertion looks valid)
  R5 legitimate use after a restart: v2 again (now 60), then v3 after it is
     published (now 160)
  R6 the witness is unavailable after a restart; v2 offered
  R7 a captured old attestation (for v1) is replayed to the role host

Usage (from the repository root):
  python -B -m experiments.pq_acceptance.rollback --out results/runs
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import platform
import statistics
import sys
import tempfile
import time
import uuid
from pathlib import Path

import cryptography
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

from experiments.compromise.run import git
from harness.vsecbench.hybrid_wrap import provision
from harness.vsecbench.pq_manifest import (Entry, Latest, ManifestDenied, ManifestRelease, ManifestTree,
                                           SignedManifest)
from harness.vsecbench.pq_share_wrap import ObjectKind, Role, ShareBinding, wrap_share
from harness.vsecbench.pq_version_witness import (PersistentManifestRelease, VersionWitness,
                                                  WitnessedManifestRelease)
from harness.vsecbench.token_sim import SimToken

ARMS = ["IN_MEMORY", "PERSISTENT", "WITNESSED"]
SCENARIOS = ["R1_no_restart", "R2_restart", "R3_restart_state_restored", "R4_restart_clock_back",
             "R5_legitimate_after_restart", "R6_witness_unavailable", "R7_replayed_attestation"]
VALIDITY = {1: (10, 100), 2: (50, 200), 3: (150, 300)}
DATASET = "rollback-fixture"


class Published:
    """One version: ciphertext, wrapped share, signed manifest and latest-version assertion."""

    def __init__(self, version, signer, token, recipient):
        self.binding = ShareBinding(DATASET, version, 7, ObjectKind.PROJECTION, "fixture", "v1", "acceptance",
                                    "software-token", Role.A)
        self.ciphertext = os.urandom(176)
        self.envelope = wrap_share(os.urandom(32), recipient, self.binding)
        self.entry = Entry.from_storage(self.binding, recipient, self.ciphertext, self.envelope)
        tree = ManifestTree(DATASET, version, [self.entry])
        self.proof = tree.proof(self.entry)
        self.manifest = SignedManifest.from_bytes(tree.sign(signer).encoded())
        self.latest = Latest.from_bytes(Latest.issue(self.manifest, *VALIDITY[version], signer).encoded())


class World:
    def __init__(self, arm, tmp):
        self.arm = arm
        self.signer = MLDSA65PrivateKey.generate()
        self.token = SimToken("rollback-A")
        self.recipient = provision(self.token)
        self.token.verify_pin("123456")
        self.versions = {v: Published(v, self.signer, self.token, self.recipient) for v in (1, 2, 3)}
        self.witness = VersionWitness(self.signer.public_key())
        self.state = Path(tmp) / f"{arm}.state.json"
        self.verifier = self.start()

    def start(self):
        pk = self.signer.public_key()
        if self.arm == "IN_MEMORY":
            return ManifestRelease(DATASET, pk)
        if self.arm == "PERSISTENT":
            return PersistentManifestRelease(DATASET, pk, self.state)
        return WitnessedManifestRelease(DATASET, pk, self.witness, self.witness.public_key)

    def restart(self):
        self.verifier = self.start()

    def publish(self, version):
        self.witness.observe(self.versions[version].latest)

    def release(self, version, now):
        p = self.versions[version]
        try:
            self.verifier.release(p.manifest, p.latest, p.entry, p.proof, binding=p.binding, ciphertext=p.ciphertext,
                                  envelope=p.envelope, token=self.token, recipient=self.recipient, now=now)
            return True
        except ManifestDenied:
            return False


def run_cell(arm, scenario):
    with tempfile.TemporaryDirectory() as tmp:
        w = World(arm, tmp)
        legit, legit_ok, rollback = 0, 0, None
        w.publish(1)
        if scenario == "R3_restart_state_restored":
            legit += 1
            legit_ok += w.release(1, 60)
            backup = w.state.read_bytes() if w.state.exists() else None
        w.publish(2)
        legit += 1
        legit_ok += w.release(2, 60)
        if scenario == "R1_no_restart":
            rollback = w.release(1, 60)
        elif scenario == "R2_restart":
            w.restart()
            rollback = w.release(1, 60)
        elif scenario == "R3_restart_state_restored":
            if backup is not None:
                w.state.write_bytes(backup)
            w.restart()
            rollback = w.release(1, 60)
        elif scenario == "R4_restart_clock_back":
            w.restart()
            rollback = w.release(1, 20)
        elif scenario == "R5_legitimate_after_restart":
            w.restart()
            legit += 2
            legit_ok += w.release(2, 60)
            w.publish(3)
            legit_ok += w.release(3, 160)
        elif scenario == "R6_witness_unavailable":
            w.restart()
            w.witness.available = False
            legit += 1
            legit_ok += w.release(2, 60)
        elif scenario == "R7_replayed_attestation":
            if arm != "WITNESSED":
                return {"applicable": False}
            captured = {}
            real = w.witness.attest
            old = VersionWitness(w.signer.public_key())          # what the witness said while v1 was current
            old._key, old.public_key = w.witness._key, w.witness.public_key
            old.observe(w.versions[1].latest)
            captured["v1"] = old.attest(DATASET, os.urandom(32))  # statement with an old nonce
            w.witness.attest = lambda dataset, nonce: captured["v1"]
            w.restart()
            rollback = w.release(1, 60)
            w.witness.attest = real
        return {"applicable": True, "rollback_released": rollback, "legit_requests": legit,
                "legit_released": legit_ok, "witness_attestations": w.witness.attestations}


def steady_state_cost(n=200, repeats=7):
    """Attestations and time per release after a restart, current version only.

    One timing of n releases says little: it moves with whatever else the machine does. The measurement is
    repeated, with the arms taken in turn inside every repeat, and reported as the median with the spread."""
    counts, times = {}, {arm: [] for arm in ARMS}
    for _ in range(repeats):
        with tempfile.TemporaryDirectory() as tmp:
            for arm in ARMS:
                w = World(arm, tmp)
                w.publish(1)
                w.publish(2)
                w.restart()
                t = time.perf_counter()
                ok = sum(w.release(2, 60) for _ in range(n))
                times[arm].append(round((time.perf_counter() - t) * 1000 / n, 3))
                seen = {"releases": n, "released": ok, "witness_attestations": w.witness.attestations}
                if counts.setdefault(arm, seen) != seen:
                    raise AssertionError(f"{arm}: counters differ between repeats: {counts[arm]} and {seen}")
    return {arm: {**counts[arm], "timing_repeats": repeats,
                  "ms_per_release": round(statistics.median(times[arm]), 3),
                  "ms_per_release_min": min(times[arm]), "ms_per_release_max": max(times[arm]),
                  "ms_per_release_runs": times[arm]} for arm in ARMS}


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="results/runs")
    ap.add_argument("--timing-repeats", type=int, default=7)
    a = ap.parse_args(argv)
    started = dt.datetime.now(dt.timezone.utc)
    run_id = started.strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
    rows = [{"arm": arm, "scenario": s, **run_cell(arm, s)} for arm in ARMS for s in SCENARIOS]
    summary = {arm: {r["scenario"]: ("n/a" if not r["applicable"] else
                                     {"rollback_released": r["rollback_released"],
                                      "legit": f'{r["legit_released"]}/{r["legit_requests"]}'})
                     for r in rows if r["arm"] == arm} for arm in ARMS}
    root = Path(__file__).resolve().parents[2]
    sources = ["experiments/pq_acceptance/rollback.py", "harness/vsecbench/pq_version_witness.py",
               "harness/vsecbench/pq_manifest.py", "harness/vsecbench/pq_share_wrap.py"]
    result = {
        "run_id": run_id, "started_utc": started.isoformat(),
        "environment": {"platform": platform.platform(), "python": platform.python_version(),
                        "cryptography": cryptography.__version__},
        "git_commit": git("rev-parse", "HEAD"), "git_dirty": bool(git("status", "--porcelain")),
        "source_sha256": {s: hashlib.sha256((root / s).read_bytes()).hexdigest() for s in sources},
        "validity": VALIDITY,
        "note": "In-process simulation with real ML-DSA-65 manifests, attestations and hybrid share wrapping on a "
                "software token. A restart is a new verifier object; the state file and the witness persist. "
                "Restoring or compromising the witness, and signer rotation, are outside this model.",
        "summary": summary, "rows": rows, "steady_state_cost": steady_state_cost(repeats=a.timing_repeats),
    }
    result["completed_utc"] = dt.datetime.now(dt.timezone.utc).isoformat()
    out = Path(a.out) / run_id
    out.mkdir(parents=True, exist_ok=False)
    (out / "stdout.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"summary": summary, "steady_state_cost": result["steady_state_cost"]}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
