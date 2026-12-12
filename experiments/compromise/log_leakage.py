"""What can an observer of the public transparency log infer? (E19 addition)

The same workload of release decisions is published in four log formats. A log
observer (no keys, but with the role public keys and full knowledge of the
format, the contract and the possible values) tries to recover each entry's
requester, region and unit.

  L_PLAIN       the decision in clear text, signatures over it
  L_HASH        an unsalted hash of the decision; the nonce is published because
                it is needed for replay protection; signatures over the hash
  L_COMMIT_SIG  a salted commitment, but the role signatures are over the
                decision itself (with the nonce published)
  L_COMMIT      a salted commitment (32-byte salt, not published) and the role
                signatures over the commitment (the format used in run.py)

Attacks: read the entry; dictionary over all possible decisions against the
hash; dictionary over all possible decisions against the role signatures (a
signature is a verifiable test of a guessed message).

Reported per format: recovery rate of (requester, region, unit), and what is
left for every format: number of entries, their order, and which roles signed.

Usage (from the repository root):
  python -B -m experiments.compromise.log_leakage --out results/runs
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import platform
import random
import sys
import uuid
from pathlib import Path

import cryptography
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

from experiments.compromise.run import CONTRACT, REGIONS, UNITS, canon, commit, git, sha
from experiments.vlm_gate.vlm_subset import contract_hash

REQUESTERS = ["analyst-1", "analyst-2", "analyst-7"]
FORMATS = ["L_PLAIN", "L_HASH", "L_COMMIT_SIG", "L_COMMIT"]


def workload(seed, n):
    rng = random.Random(seed)
    return [{"requester": rng.choice(REQUESTERS), "region": rng.choice(REGIONS), "unit": rng.randrange(UNITS),
             "version": 4, "contract_sha256": contract_hash(CONTRACT)} for _ in range(n)]


def semantic(d):
    return (d["requester"], d["region"], d["unit"])


def dictionary():
    return [{"requester": r, "region": g, "unit": u, "version": 4, "contract_sha256": contract_hash(CONTRACT)}
            for r in REQUESTERS for g in REGIONS for u in range(UNITS)]


def publish(fmt, d, sk):
    nonce = os.urandom(8).hex()
    full = dict(d, nonce=nonce)
    if fmt == "L_PLAIN":
        msg = canon(full)
        return {"decision": full, "sigs": {r: k.sign(msg).hex() for r, k in sk.items()}}
    if fmt == "L_HASH":
        h = sha(canon(full))
        return {"h": h, "nonce": nonce, "sigs": {r: k.sign(canon({"c": h})).hex() for r, k in sk.items()}}
    salt = os.urandom(32)
    c = commit(full, salt)
    if fmt == "L_COMMIT_SIG":
        msg = canon(full)
        return {"c": c, "nonce": nonce, "sigs": {r: k.sign(msg).hex() for r, k in sk.items()}}
    return {"c": c, "sigs": {r: k.sign(canon({"c": c})).hex() for r, k in sk.items()}}


def verifies(pk, sig_hex, msg):
    try:
        pk.verify(bytes.fromhex(sig_hex), msg)
        return True
    except Exception:
        return False


def observe(fmt, entry, pk, guesses):
    """Return the recovered (requester, region, unit) or None."""
    if fmt == "L_PLAIN":
        return semantic(entry["decision"])
    if fmt == "L_HASH":
        for g in guesses:
            if sha(canon(dict(g, nonce=entry["nonce"]))) == entry["h"]:
                return semantic(g)
        return None
    if fmt == "L_COMMIT_SIG":
        for g in guesses:
            if verifies(pk["A"], entry["sigs"]["A"], canon(dict(g, nonce=entry["nonce"]))):
                return semantic(g)
        return None
    # L_COMMIT: the commitment hides the decision without the salt; signatures are over the commitment.
    # The observer can still try both tests, without the salt and without the (unpublished) nonce.
    for g in guesses:
        if commit(g, b"") == entry["c"] or verifies(pk["A"], entry["sigs"]["A"], canon(g)):
            return semantic(g)
    return None


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="results/runs")
    ap.add_argument("--seed", type=int, default=20261205)
    ap.add_argument("--entries", type=int, default=24)
    a = ap.parse_args(argv)
    started = dt.datetime.now(dt.timezone.utc)
    run_id = started.strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
    sk = {r: MLDSA65PrivateKey.generate() for r in ("A", "B")}
    pk = {r: k.public_key() for r, k in sk.items()}
    decisions = workload(a.seed, a.entries)
    guesses = dictionary()
    rows = {}
    for fmt in FORMATS:
        log = [publish(fmt, d, sk) for d in decisions]
        recovered = [observe(fmt, e, pk, guesses) for e in log]
        hits = [r == semantic(d) for r, d in zip(recovered, decisions)]
        region_counts = {}
        for r in recovered:
            if r:
                region_counts[r[1]] = region_counts.get(r[1], 0) + 1
        rows[fmt] = {"entries": len(log), "recovered_exact": sum(hits), "recovery_rate": round(sum(hits) / len(log), 4),
                     "recovered_region_histogram": region_counts,
                     "visible_to_observer": {"entry_count": True, "order": True,
                                             "signing_roles": sorted(log[0]["sigs"]),
                                             "public_fields": sorted(log[0])}}
    here = Path(__file__).resolve().parent
    result = {
        "run_id": run_id, "started_utc": started.isoformat(),
        "completed_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "environment": {"platform": platform.platform(), "python": platform.python_version(),
                        "cryptography": cryptography.__version__},
        "git_commit": git("rev-parse", "HEAD"), "git_dirty": bool(git("status", "--porcelain")),
        "source_sha256": {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(here.glob("*.py"))},
        "seed": a.seed, "dictionary_size": len(guesses),
        "note": "The decision space is small (3 requesters x 2 regions x 32 units), so any unsalted value that "
                "depends only on the decision and public data can be tested by exhaustive guessing. Timing, "
                "volume and which roles signed are not hidden by any format. Refusals are not logged here; "
                "whether to log them is a separate trade-off.",
        "formats": rows,
    }
    out = Path(a.out) / run_id
    out.mkdir(parents=True, exist_ok=False)
    (out / "stdout.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
