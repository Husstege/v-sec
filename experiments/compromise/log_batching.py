"""Pattern leakage of the transparency log and what batching and padding cost (E27).

E20 showed that a salted commitment with signatures over it hides what a log
entry is about. Left visible: how many entries appear and when. Refusals are
not logged, so an observer who sees a request arrive (on the network, at the
requester's side) and then sees whether an entry appears, learns whether the
request was granted. This experiment measures that pattern leakage and how
far fixed batches and padding reduce it, against the delay they add.

Publication policies
  IMMEDIATE        every granted release appears in the log at once (run.py)
  BATCH_T          every T seconds all pending entries are published together in
                   random order; no padding
  PADDED_T_B       every T seconds exactly B entries are published: pending real
                   entries first (oldest first), the rest dummies; real entries
                   above B wait for the next batch

A dummy is a salted commitment to a dummy decision, signed by both roles like
any entry. By E20 an observer without the openings cannot tell it from a real
entry; that indistinguishability is assumed here, not re-measured.

Observer (strong): sees every request arrival time and the public log (entry
count and publication time). Measured per policy
  grant inference  per request, guess granted or refused from the log; accuracy
                   and advantage over always guessing the majority class
  linking          per granted request, probability that the observer picks its
                   entry from the first publication after the arrival
  volume           correlation between true granted releases and published
                   entries per hour
Costs: release delay (the witness releases its share only after the entry is
in a published batch), dummy entries, role signatures.

Usage (from the repository root):
  python -B -m experiments.compromise.log_batching --out results/runs
"""

from __future__ import annotations

import argparse
import bisect
import datetime as dt
import hashlib
import json
import math
import platform
import random
import statistics
import sys
import uuid
from pathlib import Path

from experiments.compromise.run import git

PERIODS = (10, 60, 300)


def workload(seed, hours, quiet_rate, busy_rate, busy_share, grant_rate):
    """Arrivals over simulated time: 10-minute blocks, each busy with probability busy_share."""
    rng = random.Random(seed)
    reqs, t = [], 0.0
    for block in range(hours * 6):
        start, rate = block * 600.0, busy_rate if rng.random() < busy_share else quiet_rate
        t = start
        while True:
            t += rng.expovariate(rate)
            if t >= start + 600:
                break
            reqs.append({"t": t, "granted": rng.random() < grant_rate})
    return reqs


def publish(policy, reqs, horizon, period=None, size=None, seed=0):
    """Return batches [(time, [request index or None for a dummy])] and per-request publication time."""
    rng = random.Random(seed)
    granted = [i for i, r in enumerate(reqs) if r["granted"]]
    pub = {}
    if policy == "IMMEDIATE":
        batches = [(reqs[i]["t"], [i]) for i in granted]
        for i in granted:
            pub[i] = reqs[i]["t"]
        return batches, pub
    batches, pending, j = [], [], 0
    for k in range(1, math.ceil(horizon / period) + 2):
        tick = k * period
        while j < len(granted) and reqs[granted[j]]["t"] <= tick:
            pending.append(granted[j])
            j += 1
        if size is None:
            out, pending = pending, []
        else:
            out, pending = pending[:size], pending[size:]
            out = out + [None] * (size - len(out))
        rng.shuffle(out)
        for i in out:
            if i is not None:
                pub[i] = tick
        batches.append((tick, out))                  # an empty batch is visible as no entries at that tick
    return batches, pub


def observe(reqs, batches, immediate=False):
    """Grant inference and linking for a strong observer who sees arrivals and the public log."""
    if immediate:                                  # an entry appears exactly when a granted request arrives
        at = {b[0] for b in batches}
        acc = sum(r["granted"] == (r["t"] in at) for r in reqs) / len(reqs)
        base = max(sum(r["granted"] for r in reqs), sum(not r["granted"] for r in reqs)) / len(reqs)
        return {"grant_inference_accuracy": round(acc, 4), "grant_inference_accuracy_raw": round(acc, 4),
                "majority_baseline": round(base, 4),
                "grant_inference_advantage": round(acc - base, 4), "linking_success": 1.0}
    times = [b[0] for b in batches]
    sizes = [len(b[1]) for b in batches]
    # group requests by the first publication at or after their arrival
    window = {}
    for i, r in enumerate(reqs):
        k = bisect.bisect_left(times, r["t"])
        window.setdefault(k, []).append(i)
    correct, link = 0, []
    for k, idx in window.items():
        published = sizes[k] if k < len(sizes) else 0
        arrivals = len(idx)
        # entries published at this tick that the observer cannot explain by earlier arrivals are ignored:
        # the observer's best rule is to guess "granted" when published/arrivals >= 1/2
        guess = published / arrivals >= 0.5 if arrivals else False
        if published == 0:
            guess = False
        correct += sum(reqs[i]["granted"] == guess for i in idx)
        if k < len(batches):
            members = set(batches[k][1])
            for i in idx:
                if reqs[i]["granted"]:
                    link.append(1 / sizes[k] if i in members else 0.0)
    base = max(sum(r["granted"] for r in reqs), sum(not r["granted"] for r in reqs)) / len(reqs)
    acc = max(correct / len(reqs), base)          # the observer can always fall back to the majority guess
    return {"grant_inference_accuracy": round(acc, 4),
            "grant_inference_accuracy_raw": round(correct / len(reqs), 4),     # the count rule itself, no floor
            "majority_baseline": round(base, 4),
            "grant_inference_advantage": round(acc - base, 4),
            "linking_success": round(statistics.fmean(link), 4) if link else 0.0}


def log_independent_of_grants(policy, reqs, horizon, T, B, seed):
    """Does what the observer sees of the log (publication times and entry counts) depend on the grants?

    The count rule in observe() is one observer. This asks the question for every observer of times and
    counts: the same arrivals are published with every request granted, with none granted and with the real
    outcomes inverted. If the log looks the same each time, it carries nothing about the grants."""
    def seen(rs):
        return [(tick, len(members)) for tick, members in publish(policy, rs, horizon, T, B, seed)[0]]
    real = seen(reqs)
    return all(seen([dict(r, granted=g(r)) for r in reqs]) == real
               for g in (lambda r: True, lambda r: False, lambda r: not r["granted"]))


def hourly_correlation(reqs, batches, hours):
    true = [0] * hours
    seen = [0] * hours
    for r in reqs:
        if r["granted"]:
            true[min(int(r["t"] // 3600), hours - 1)] += 1
    for t, members in batches:
        h = int((t - 1e-9) // 3600) if t > 0 else 0   # a tick closes the interval before it
        if h < hours:
            seen[h] += len(members)
    if len(set(seen)) == 1:
        return None, seen                            # constant per hour: nothing to correlate
    return round(statistics.correlation(true, seen), 4), seen


def costs(reqs, batches, pub):
    delays = sorted(pub[i] - reqs[i]["t"] for i in pub)
    entries = sum(len(m) for _, m in batches)
    real = len(pub)
    q = lambda p: round(delays[min(len(delays) - 1, int(p * len(delays)))], 2)
    return {"real_entries": real, "dummy_entries": entries - real, "log_entries": entries,
            "role_signatures": 2 * entries, "delay_mean_s": round(statistics.fmean(delays), 2),
            "delay_p50_s": q(0.5), "delay_p95_s": q(0.95), "delay_max_s": round(delays[-1], 2)}


def run(seed=20261205, hours=24, quiet_rate=0.01, busy_rate=0.2, busy_share=0.3, grant_rate=0.85):
    reqs = workload(seed, hours, quiet_rate, busy_rate, busy_share, grant_rate)
    horizon = hours * 3600.0
    configs = [("IMMEDIATE", None, None)]
    for T in PERIODS:
        configs.append((f"BATCH_{T}", T, None))
        counts = {}
        for r in reqs:
            if r["granted"]:
                counts[int(r["t"] // T)] = counts.get(int(r["t"] // T), 0) + 1
        per = sorted(counts.get(k, 0) for k in range(math.ceil(horizon / T)))
        for label, b in (("max", per[-1]), ("p95", max(1, per[int(0.95 * len(per))]))):
            configs.append((f"PADDED_{T}_{label}", T, b))
    rows = []
    for name, T, B in configs:
        policy = "IMMEDIATE" if T is None else "BATCHED"
        batches, pub = publish(policy, reqs, horizon, T, B, seed)
        corr, _ = hourly_correlation(reqs, batches, hours)
        rows.append({"policy": name, "period_s": T, "batch_size": B, **observe(reqs, batches, T is None),
                     "log_independent_of_grants": log_independent_of_grants(policy, reqs, horizon, T, B, seed),
                     "hourly_volume_correlation": corr, **costs(reqs, batches, pub),
                     "unpublished_at_end": sum(r["granted"] for r in reqs) - len(pub)})
    return reqs, rows


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="results/runs")
    ap.add_argument("--seed", type=int, default=20261205)
    ap.add_argument("--hours", type=int, default=24)
    a = ap.parse_args(argv)
    started = dt.datetime.now(dt.timezone.utc)
    run_id = started.strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
    params = {"seed": a.seed, "hours": a.hours, "quiet_rate": 0.01, "busy_rate": 0.2, "busy_share": 0.3,
              "grant_rate": 0.85}
    reqs, rows = run(**params)
    here = Path(__file__).resolve().parent
    result = {
        "run_id": run_id, "started_utc": started.isoformat(),
        "completed_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "environment": {"platform": platform.platform(), "python": platform.python_version()},
        "git_commit": git("rev-parse", "HEAD"), "git_dirty": bool(git("status", "--porcelain")),
        "source_sha256": {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(here.glob("*.py"))},
        "workload": dict(params, requests=len(reqs), granted=sum(r["granted"] for r in reqs)),
        "note": "Simulated time, no cryptography: dummy entries are assumed indistinguishable from real ones "
                "(salted commitments, E20). Batch sizes labelled 'max' and 'p95' are taken from this same "
                "workload, so they are oracle choices; a deployment sets B from expected capacity. The observer "
                "sees every request arrival. Its grant guess is the count rule per publication window; "
                "grant_inference_accuracy is floored at the majority baseline, grant_inference_accuracy_raw is not. "
                "log_independent_of_grants does not depend on that rule: it republishes the same arrivals with all, "
                "none and the inverted grants and compares publication times and entry counts.",
        "rows": rows,
    }
    out = Path(a.out) / run_id
    out.mkdir(parents=True, exist_ok=False)
    (out / "stdout.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
