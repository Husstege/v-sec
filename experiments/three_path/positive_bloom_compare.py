"""Use a Bloom candidate screen and the native VSEC CSV index and chunk methods."""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import secrets
import subprocess
import tempfile
from contextlib import ExitStack, contextmanager
from pathlib import Path

from .fixture import DEFAULT_RECORDS, DEFAULT_SEED, KEY_SIZE, REGIONS, REGION_SIZE, generate, oracle, query_manifest
from .instrumentation import QueryCounters
from .native_compare import SOURCE_SHA256, NativeActivation, build_bridge, merge_native_counters, report
from .paths import INDEX_ENTRY_SIZE
from .scoped import PathBScoped, ScopedResult, policy_details


class FixtureBloom:
    def __init__(self, keys: list[bytes], *, all_candidates: bool = False) -> None:
        self.size = max(64, len(keys) * 10)
        self.bits = bytearray((self.size + 7) // 8)
        self.routing_key = secrets.token_bytes(32)
        if all_candidates:
            self.bits[:] = b"\xff" * len(self.bits)
        else:
            for key in keys:
                for position in self.positions(key):
                    self.bits[position // 8] |= 1 << (position % 8)

    def positions(self, key: bytes):
        digest = hmac.digest(self.routing_key, key, "sha256")
        start = int.from_bytes(digest[:16], "big")
        step = int.from_bytes(digest[16:], "big") | 1
        for attempt in range(7):
            yield (start + step * attempt) % self.size

    def candidate(self, key: bytes, counters: QueryCounters) -> bool:
        possible = True
        for position in self.positions(key):
            counters.index_bytes_read += 1
            possible &= bool(self.bits[position // 8] & (1 << (position % 8)))
        return possible


def catalog_message(process, message: dict) -> dict:
    process.stdin.write(json.dumps(message) + "\n")
    process.stdin.flush()
    line = process.stdout.readline()
    if not line:
        raise RuntimeError("native catalog process closed without a result")
    return json.loads(line)


@contextmanager
def sealed_catalog(bridge: Path, catalog: bytes, key: bytes):
    with subprocess.Popen(
        ["dotnet", str(bridge)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, text=True, bufsize=1,
    ) as process:
        try:
            metadata = catalog_message(process, {
                "scope_key": base64.b64encode(key).decode("ascii"),
                "fixture_catalog": base64.b64encode(catalog).decode("ascii"),
            })
            yield process, metadata
        finally:
            process.stdin.close()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


class PositiveBloomActivation(NativeActivation):
    def __init__(self, reference, records, bridge, *, all_candidates=False) -> None:
        super().__init__(reference, records, bridge)
        lines: dict[str, list[bytes]] = {}
        keys: dict[str, list[bytes]] = {}
        for chunk, members in enumerate(self.chunks):
            region = members[0][:REGION_SIZE].decode("ascii")
            for slot, record in enumerate(members):
                row_region = record[:REGION_SIZE].decode("ascii")
                if row_region != region:
                    raise ValueError("the routing experiment requires scope-aligned chunks")
                record_id = record[REGION_SIZE:KEY_SIZE].decode("ascii")
                lines.setdefault(region, []).append(f"{region},{record_id},{chunk},{slot}\n".encode("ascii"))
                keys.setdefault(region, []).append(record[:KEY_SIZE])
        self.catalogs = {region: b"region,record_id,chunk,slot\n" + b"".join(rows) for region, rows in lines.items()}
        self.filters = {region: FixtureBloom(members, all_candidates=all_candidates) for region, members in keys.items()}
        self.sessions = {}

    def prepare_catalogs(self, stack: ExitStack) -> dict:
        reference = self.reference
        protected_bytes = 0
        for region, catalog in self.catalogs.items():
            label = b"region" + region.encode("ascii")
            key = reference.custodian.unit_key(reference.contract_digest, reference.version, label)
            process, metadata = stack.enter_context(sealed_catalog(self.bridge, catalog, key))
            if metadata["cleartext_catalog_header_visible"]:
                raise RuntimeError("the sealed catalog exposed its CSV header")
            self.sessions[region] = process
            protected_bytes += metadata["protected_catalog_bytes"]
        self.catalogs.clear()
        clear_index_bytes = reference.store.size("B/index")
        return {
            "B_scoped": {
                "index_storage_bytes": clear_index_bytes,
                "plaintext_key_fields_in_index_layout": clear_index_bytes // INDEX_ENTRY_SIZE,
            },
            "C_native_index_positive_bloom": {
                "index_storage_bytes": protected_bytes,
                "plaintext_key_fields_in_index_layout": 0,
            },
        }

    def lookup_index(self, region: str, index_key: bytes, query_key: bytes) -> dict:
        return catalog_message(self.sessions[region], {
            "scope_key": base64.b64encode(index_key).decode("ascii"),
            "route_key": query_key.decode("ascii"),
        })

    def query(self, query) -> ScopedResult:
        reference = self.reference
        counters = QueryCounters()
        details = {
            **policy_details(), "bloom_candidate": None, "native_exact_lookup": False,
            "routing_authenticated_plaintext_bytes": 0, "native_exact_result": None,
        }
        query, admitted, reason = reference.admit(query, counters, details)
        if admitted is None:
            return ScopedResult(reason, None, counters, details)
        version, contract, tag = admitted
        bloom = self.filters.get(query.region)
        details["bloom_candidate"] = bloom is not None and bloom.candidate(query.key, counters)
        if not details["bloom_candidate"]:
            return ScopedResult("not_found", None, counters, details)

        region_label = b"region" + query.key[:REGION_SIZE]
        index_unit = reference.chunk_count + REGIONS.index(query.region)
        index_key, reason = reference.request_key(query, version, index_unit, region_label, contract, tag)
        if index_key is None:
            return ScopedResult(reason, None, counters, details)
        observed = self.lookup_index(query.region, index_key, query.key)
        details["native_exact_lookup"] = True
        details["routing_authenticated_plaintext_bytes"] = observed["authenticated_plaintext_bytes"]
        details["native_exact_result"] = observed["location"] is not None
        merge_native_counters(counters, observed)
        counters.decrypted_units.add("native/authenticated-index")
        if observed["location"] is None:
            return ScopedResult("not_found", None, counters, details)
        chunk, slot = observed["location"]
        if not (
            0 <= chunk < reference.chunk_count
            and reference.labels[chunk] == region_label
            and 0 <= slot < len(self.chunks[chunk])
        ):
            raise RuntimeError("native index returned a location outside the authorized scope")
        scope_key, reason = reference.request_key(query, version, chunk, reference.labels[chunk], contract, tag)
        if scope_key is None:
            return ScopedResult(reason, None, counters, details)
        if not hmac.compare_digest(index_key, scope_key):
            raise RuntimeError("routing and payload scope keys differ")
        return self.activate(query, counters, details, chunk, slot, scope_key)


def run(bridge: Path, *, all_candidates: bool = False) -> dict:
    fixture = generate(DEFAULT_SEED, DEFAULT_RECORDS)
    queries = query_manifest(fixture)
    answers = oracle(fixture, queries)
    baseline = PathBScoped(fixture, key_scope="region")
    candidate = PositiveBloomActivation(baseline, fixture.records, bridge, all_candidates=all_candidates)
    with ExitStack() as stack:
        at_rest = candidate.prepare_catalogs(stack)
        cases = compare_queries(queries, answers, baseline, candidate)
    return {
        "fixture_sha256": fixture.digest(), "source_sha256": SOURCE_SHA256,
        "bloom_mode": "all_candidates" if all_candidates else "keyed_fixture_screen",
        "index_artifact_layout": at_rest, "cases": cases,
    }


def compare_queries(queries, answers, baseline, candidate) -> list:
    cases = []
    for query, answer in zip(queries, answers, strict=True):
        readings = {}
        for name, path in (("B_scoped", baseline), ("C_native_index_positive_bloom", candidate)):
            result = path.query(query)
            observed = report(result)
            if (
                observed["status"] != answer["status"]
                or observed["response_sha256"] != answer["response_sha256"]
                or observed["returned_bytes"] != answer["response_bytes"]
                or (answer["status"] != "ok" and observed["protected_source_bytes_read"])
                or (answer["status"] in {"denied", "stale_version"} and (
                    result.counters.index_bytes_read or observed["authenticated_plaintext_bytes"]
                ))
            ):
                raise RuntimeError(f"{name} disagreed with the oracle or counter boundary on {query.query_id}")
            readings[name] = {**observed, **result.counters.as_dict()}
            readings[name].pop("elapsed_ns")
        cases.append({"query_id": query.query_id, "case": query.case, "paths": readings})
    return cases


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vsec-source", type=Path, required=True, help="local VsecIndexPackReader.cs")
    parser.add_argument("--all-candidates", action="store_true", help="force exact verification of every admitted query")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="vsec-index-") as directory:
        try:
            bridge = build_bridge(args.vsec_source, Path(directory))
            print(json.dumps(run(bridge, all_candidates=args.all_candidates), indent=2))
        except subprocess.CalledProcessError as error:
            if error.stdout and error.cmd[:2] == ["dotnet", "build"]:
                parser.exit(2, error.stdout)
            parser.exit(2, "Native VSEC synthetic index/activation failed.\n")
        except (OSError, ValueError, RuntimeError) as error:
            parser.exit(2, f"{error}\n")


if __name__ == "__main__":
    main()
