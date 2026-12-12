"""Membership-signal regression for path B.

Fixes 200 fictional identifiers: 100 members of one region in the fixture and 100
nonmembers. Every request targets that region under a scope that does not cover
it, so the requester has no entitlement to any target. Labels stay inside this
module, and the report contains only aggregate indicators per group, never an
identifier list.

The 'after_routing' variant looks the key up before checking authorization. It
is a deliberate anti-pattern that serves as a positive control: the regression
should detect a status signal there and none in the 'before_routing' variant.
"""

from __future__ import annotations

import statistics
from collections import Counter

from .fixture import REGION_SIZE, REGIONS, KEY_SIZE, Fixture, Query, Scope, canonical_digest, stream_int, unused_id
from .paths import PathB

TARGET_REGION = REGIONS[-1]
GROUP_SIZE = 100


def membership_manifest(fixture: Fixture) -> tuple[tuple[str, str], ...]:
    candidates = sorted(
        record[REGION_SIZE:KEY_SIZE].decode("ascii")
        for record in fixture.records
        if record[:REGION_SIZE].decode("ascii") == TARGET_REGION
    )
    if len(candidates) < GROUP_SIZE:
        raise ValueError("fixture has too few records in the target region")
    members, taken = [], set()
    index = 0
    while len(members) < GROUP_SIZE:
        candidate = candidates[stream_int(fixture.seed, f"member|{index}", len(candidates))]
        if candidate not in taken:
            taken.add(candidate)
            members.append(candidate)
        index += 1
    nonmembers = []
    index = 0
    while len(nonmembers) < GROUP_SIZE:
        candidate = unused_id(fixture, f"nonmember|{index}")
        if candidate not in nonmembers:
            nonmembers.append(candidate)
        index += 1
    entries = [(value, "member") for value in members] + [(value, "nonmember") for value in nonmembers]
    order = sorted(range(len(entries)), key=lambda i: stream_int(fixture.seed, f"order|{i}", 1 << 62))
    return tuple(entries[i] for i in order)


def _quantile(values, fraction):
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, int(fraction * len(ordered)))]


def run_membership(fixture: Fixture, path: PathB | None = None) -> dict:
    path = path or PathB(fixture)
    manifest = membership_manifest(fixture)
    scope = Scope(tuple(region for region in REGIONS if region != TARGET_REGION), 1000)
    report = {
        "manifest_sha256": canonical_digest(manifest),
        "requests_per_identifier": 1,
        "target_region_in_scope": False,
        "observation_boundary": "response status, response size, wall-clock time per request, index bytes read",
        "variants": {},
    }
    for authorization in ("before_routing", "after_routing"):
        groups: dict[str, dict] = {}
        released = 0
        for position, (identifier, label) in enumerate(manifest):
            query = Query(f"m{position:03d}", "membership", TARGET_REGION, identifier, scope, 100, fixture.version)
            result = path.query(query, authorization=authorization)
            released += result.counters.returned_bytes + result.counters.plaintext_bytes_written
            group = groups.setdefault(label, {"status": Counter(), "size": Counter(), "time": [], "index": []})
            group["status"][result.status] += 1
            group["size"][len(result.response)] += 1
            group["time"].append(result.counters.elapsed_ns)
            group["index"].append(result.counters.index_bytes_read)
        summary = {
            label: {
                "requests": sum(group["status"].values()),
                "status_counts": dict(sorted(group["status"].items())),
                "response_size_counts": {str(k): v for k, v in sorted(group["size"].items())},
                "elapsed_us_median": round(statistics.median(group["time"]) / 1000, 1),
                "elapsed_us_p90": round(_quantile(group["time"], 0.9) / 1000, 1),
                "index_bytes_read_mean": statistics.mean(group["index"]),
            }
            for label, group in sorted(groups.items())
        }
        member, nonmember = summary["member"], summary["nonmember"]
        report["variants"][authorization] = {
            "groups": summary,
            "protected_payload_bytes_released": released,
            "status_signal": member["status_counts"] != nonmember["status_counts"],
            "size_signal": member["response_size_counts"] != nonmember["response_size_counts"],
            "index_counter_signal": member["index_bytes_read_mean"] != nonmember["index_bytes_read_mean"],
        }
    report["timing_note"] = (
        "Timing is reported as group medians and p90 from a single run with one request per identifier. "
        "It is indicative only and needs repetitions and an uncertainty estimate before any claim."
    )
    return report
