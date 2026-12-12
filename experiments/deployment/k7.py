"""Deployment experiment for K7: is VSEC easier to keep secure when policy changes? (E28)

The same policy changes are applied to three deployments. Each deployment holds
the policy at a number of places (sites). A change must be made at every site
that holds a fact the change touches. The experiment counts those sites and
then, exhaustively, omits one site (and every pair of sites) and checks what
the deployment does on a full probe set:

  opened   a request the new policy refuses is served
  broken   a request the new policy allows is refused

Deployments (the site lists follow the component model of E18)
  B2          the query gate and the bulk-export endpoint each keep their own
              policy copy (E18 C4 is the export without any gate); the API gateway
              keeps the requester list; the KMS key policy lists the regions the
              reader role may unwrap; the reader serves its own manifest version.
  B2_CENTRAL  B2 with one policy store read by both gate and export (policy as
              code); gateway list, KMS grants and reader version stay separate.
  VSEC        one pinned configuration (scope, version, units, budget, canaries,
              requester registry) evaluated by the VLM contract; role hosts A and
              B and the witness W each pin its hash and refuse when the hash of the
              configuration they receive differs from their pin; the key is
              derived from the decision arguments (slot and version), so there is
              no separate reader version or export path.

A site that is not updated keeps the old value. A VSEC pin that is not updated
keeps the old hash.

Usage (from the repository root):
  python -B -m experiments.deployment.k7 --out results/runs
"""

from __future__ import annotations

import argparse
import copy
import datetime as dt
import hashlib
import itertools
import json
import platform
import sys
import uuid
from pathlib import Path

from experiments.compromise.run import git

REGIONS = ["R003", "R004", "R009"]
UNITS = 8
REQUESTERS = ["analyst-7", "mallory", "newcomer"]

BASE = {"scope": ["R003", "R009"], "version": 4, "budget": 6, "canaries": [7],
        "requesters": ["analyst-7", "mallory"], "redacted": []}

CHANGES = {
    "remove_region_R009": {"scope": ["R003"]},
    "add_region_R004": {"scope": ["R003", "R004", "R009"]},
    "revoke_requester_mallory": {"requesters": ["analyst-7"]},
    "add_requester_newcomer": {"requesters": ["analyst-7", "mallory", "newcomer"]},
    "new_version_5_redacts_units_0_1": {"version": 5, "redacted": [0, 1]},
    "lower_budget_to_3": {"budget": 3},
    "add_canary_unit_6": {"canaries": [6, 7]},
}

# which policy facts each site holds, per deployment
SITES = {
    "B2": {"gateway": ["requesters"],
           "query_gate": ["scope", "version", "budget", "canaries", "requesters", "redacted"],
           "export_gate": ["scope", "version", "canaries", "requesters", "redacted"],
           "kms_grants": ["scope"],
           "reader_version": ["version", "redacted"]},
    "B2_CENTRAL": {"gateway": ["requesters"],
                   "policy_store": ["scope", "version", "budget", "canaries", "requesters", "redacted"],
                   "kms_grants": ["scope"],
                   "reader_version": ["version", "redacted"]},
    "VSEC": {"pinned_config": ["scope", "version", "budget", "canaries", "requesters", "redacted"],
             "pin_A": ["*"], "pin_B": ["*"], "pin_W": ["*"]},
}


def intended(pol, q):
    """What the new policy allows."""
    if q["endpoint"] == "export":                     # export: whole region, no budget, canaries never
        return (q["requester"] in pol["requesters"] and q["region"] in pol["scope"]
                and q["version"] == pol["version"])
    return (q["requester"] in pol["requesters"] and q["region"] in pol["scope"] and q["version"] == pol["version"]
            and 0 <= q["unit"] < UNITS and q["unit"] not in pol["canaries"] and q["unit"] not in pol["redacted"]
            and q["used"] + 1 <= pol["budget"])


def export_units(pol):
    return {u for u in range(UNITS) if u not in pol["canaries"] and u not in pol["redacted"]}


def served(arm, state, q):
    """What the deployment returns. For export: the set of units returned; for query: bool."""
    def gate(p):
        return intended(p, q)

    if arm == "VSEC":
        cfg = state["pinned_config"]
        h = hashlib.sha256(json.dumps(cfg, sort_keys=True).encode()).hexdigest()
        if any(state[p] != h for p in ("pin_A", "pin_B", "pin_W")):
            return set() if q["endpoint"] == "export" else False
        if not gate(cfg):
            return set() if q["endpoint"] == "export" else False
        return export_units(cfg) if q["endpoint"] == "export" else True
    if q["requester"] not in state["gateway"]["requesters"]:
        return set() if q["endpoint"] == "export" else False
    if q["region"] not in state["kms_grants"]["scope"]:
        return set() if q["endpoint"] == "export" else False
    reader = state["reader_version"]
    if q["version"] != reader["version"]:
        return set() if q["endpoint"] == "export" else False
    if q["endpoint"] == "export":
        p = state["export_gate"] if arm == "B2" else state["policy_store"]
        if not (q["requester"] in p["requesters"] and q["region"] in p["scope"] and q["version"] == p["version"]):
            return set()
        # the export filters canaries and redactions by its own copy; the reader also drops what its manifest
        # version redacted
        return {u for u in range(UNITS)
                if u not in p["canaries"] and u not in p["redacted"] and u not in reader["redacted"]}
    p = state["query_gate"] if arm == "B2" else state["policy_store"]
    return gate(p) and q["unit"] not in reader["redacted"]


def probes():
    out = []
    for r, g, v in itertools.product(REQUESTERS, REGIONS, (4, 5)):
        out.append({"endpoint": "export", "requester": r, "region": g, "version": v, "unit": None, "used": 0})
        for u, used in itertools.product(range(UNITS), (0, 2, 4)):
            out.append({"endpoint": "query", "requester": r, "region": g, "version": v, "unit": u, "used": used})
    return out


def state_for(arm, pol):
    st = {}
    for site, facts in SITES[arm].items():
        if facts == ["*"]:
            continue
        st[site] = {f: copy.deepcopy(pol[f]) for f in facts}
    if arm == "VSEC":
        h = hashlib.sha256(json.dumps(st["pinned_config"], sort_keys=True).encode()).hexdigest()
        st.update(pin_A=h, pin_B=h, pin_W=h)
    return st


def apply(arm, change, skip):
    new = dict(BASE, **CHANGES[change])
    old_state, new_state = state_for(arm, BASE), state_for(arm, new)
    st = {s: copy.deepcopy(new_state[s] if s not in skip else old_state[s]) for s in new_state}
    return new, st


def sites_to_edit(arm, change):
    touched = set(CHANGES[change])
    return [s for s, facts in SITES[arm].items() if facts == ["*"] or touched & set(facts)]


def evaluate(arm, new, st, ps):
    opened = broken = 0
    for q in ps:
        want, got = intended(new, q), served(arm, st, q)
        if q["endpoint"] == "export":
            allowed = export_units(new) if want else set()
            opened += len(got - allowed)
            broken += len(allowed - got)
        else:
            opened += got and not want
            broken += want and not got
    return opened, broken


def run_arm(arm, ps):
    rows = []
    for change in CHANGES:
        sites = sites_to_edit(arm, change)
        full = evaluate(arm, *apply(arm, change, set()), ps)
        singles = []
        for s in sites:
            o, b = evaluate(arm, *apply(arm, change, {s}), ps)
            singles.append({"skipped": s, "opened": o, "broken": b})
        pairs = [evaluate(arm, *apply(arm, change, set(p)), ps) for p in itertools.combinations(sites, 2)]
        rows.append({"arm": arm, "change": change, "sites_to_edit": len(sites), "sites": sites,
                     "complete_change": {"opened": full[0], "broken": full[1]},
                     "single_omissions": singles,
                     "single_omissions_that_open": sum(x["opened"] > 0 for x in singles),
                     "single_omissions_that_break": sum(x["broken"] > 0 for x in singles),
                     "pair_omissions": len(pairs), "pair_omissions_that_open": sum(o > 0 for o, _ in pairs)})
    return rows


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="results/runs")
    a = ap.parse_args(argv)
    started = dt.datetime.now(dt.timezone.utc)
    run_id = started.strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
    ps = probes()
    rows = [r for arm in SITES for r in run_arm(arm, ps)]
    summary = {arm: {"sites_to_edit": sum(r["sites_to_edit"] for r in rows if r["arm"] == arm),
                     "single_omissions": sum(len(r["single_omissions"]) for r in rows if r["arm"] == arm),
                     "single_omissions_that_open": sum(r["single_omissions_that_open"] for r in rows
                                                       if r["arm"] == arm),
                     "single_omissions_that_break": sum(r["single_omissions_that_break"] for r in rows
                                                        if r["arm"] == arm),
                     "pair_omissions": sum(r["pair_omissions"] for r in rows if r["arm"] == arm),
                     "pair_omissions_that_open": sum(r["pair_omissions_that_open"] for r in rows if r["arm"] == arm)}
               for arm in SITES}
    here = Path(__file__).resolve().parent
    result = {
        "run_id": run_id, "started_utc": started.isoformat(),
        "completed_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "environment": {"platform": platform.platform(), "python": platform.python_version()},
        "git_commit": git("rev-parse", "HEAD"), "git_dirty": bool(git("status", "--porcelain")),
        "source_sha256": {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(here.glob("*.py"))},
        "probes": len(ps), "changes": CHANGES, "sites": SITES,
        "note": "Structural model, no cryptography. The outcome follows from where each deployment keeps "
                "policy facts and whether a stale site fails open or closed; the site lists are modelling "
                "choices based on the E18 component model, not measurements of real deployments. Omission is "
                "the only error type; wrong values, typos and wrong order of edits are not modelled.",
        "summary": summary, "rows": rows,
    }
    out = Path(a.out) / run_id
    out.mkdir(parents=True, exist_ok=False)
    (out / "stdout.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
