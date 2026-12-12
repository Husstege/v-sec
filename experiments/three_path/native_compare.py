"""Compare DataLense's native VSEC chunk activation with the scoped reference.

Both arms share the scoped reference with region keys and an embedded contract:
the same admission checks before any index lookup, the same index, and the same
custodian release with presence and attestation. They differ only in the
protected chunk step: the reference decrypts its AES-GCM chunk, the native arm
passes the released region key and the chunk's fixture records to the bridge.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from .fixture import DEFAULT_RECORDS, DEFAULT_SEED, KEY_SIZE, MARKER_PATTERN, RECORD_SIZE, generate, oracle, query_manifest
from .instrumentation import QueryCounters
from .scoped import PathBScoped, ScopedResult, chunk_layout, policy_details


SOURCE_SHA256 = "61f5d895b8d623ff5c00274b7e4eaa42ffd34b0c894c928f008199eb0057f3b5"
BRIDGE = Path(__file__).with_name("native_bridge")


def instrumented_source(source_file: Path) -> str:
    data = source_file.read_bytes()
    if hashlib.sha256(data).hexdigest() != SOURCE_SHA256:
        raise ValueError("the VSEC source differs from the reviewed local revision")
    source = data.decode("utf-8-sig").replace("\r\n", "\n")
    decrypt = "gcm.Decrypt(nonce, ciphertext, tag, plaintext, associatedData);"
    if source.count(decrypt) != 1:
        raise ValueError("expected one native AEAD call site")
    source = source.replace(
        decrypt,
        "global::NativeChunkCounters.Submitted += ciphertext.Length;\n"
        f"            {decrypt}\n"
        "            global::NativeChunkCounters.ObserveAuthenticated(plaintext);",
    )
    extract = re.compile(
        r"(?m)^(?P<indent>[ \t]*)byte\[\] payload = ExtractSinglePayload\(innerPlain\);\n"
        r"(?P=indent)CryptographicOperations.ZeroMemory\(innerPlain\);$"
    )
    source, anchors = extract.subn(
        lambda match: (
            f'{match["indent"]}byte[] payload = ExtractSinglePayload(innerPlain);\n'
            f'{match["indent"]}global::NativeChunkCounters.Observe(innerPlain, payload);\n'
            f'{match["indent"]}CryptographicOperations.ZeroMemory(innerPlain);\n'
            f'{match["indent"]}global::NativeChunkCounters.ObserveReleased(innerPlain);'
        ),
        source,
    )
    if anchors != 1:
        raise ValueError("expected one verified payload extraction site")
    index_anchor = "private static readonly JsonSerializerOptions JsonOptions = new();"
    if source.count(index_anchor) != 1:
        raise ValueError("expected one DataLense index reader anchor")
    return source.replace(index_anchor, index_anchor + """

    internal static IReadOnlyDictionary<string, string>? ExperimentLookupFixtureRow(
        string csv, IReadOnlyDictionary<string, string> keyFields)
    {
        try
        {
            return LookupCsvRow(csv, keyFields);
        }
        catch (InvalidOperationException ex) when (ex.Message == "Index composite key not found.")
        {
            return null;
        }
    }
""")


def build_bridge(source_file: Path, directory: Path) -> Path:
    for name in ("NativeChunkBridge.csproj", "Program.cs", "IndexRouting.cs"):
        shutil.copyfile(BRIDGE / name, directory / name)
    (directory / "InstrumentedVsecReader.cs").write_text(instrumented_source(source_file), encoding="utf-8")
    restore_config = directory / "NuGet.Config"
    restore_config.write_text(
        '<?xml version="1.0" encoding="utf-8"?><configuration><packageSources><clear /></packageSources></configuration>',
        encoding="utf-8",
    )
    subprocess.run(
        [
            "dotnet", "build", "--nologo", "--verbosity", "quiet", "-c", "Release",
            f"-p:RestoreConfigFile={restore_config}",
        ],
        cwd=directory, env={
            **os.environ,
            "DOTNET_CLI_HOME": str(directory / "dotnet-home"),
            "DOTNET_CLI_TELEMETRY_OPTOUT": "1",
            "DOTNET_GENERATE_ASPNET_CERTIFICATE": "false",
            "DOTNET_NOLOGO": "1",
        },
        check=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=60,
    )
    return directory / "bin" / "Release" / "net8.0" / "NativeChunkBridge.dll"


class NativeActivation:
    name = "C_native_activation_only"

    def __init__(self, reference: PathBScoped, records, bridge: Path, runner=subprocess.run) -> None:
        self.reference = reference
        self.chunks = chunk_layout(records, reference.key_scope, reference.chunk_records)
        self.bridge = bridge
        self.runner = runner

    def query(self, query) -> ScopedResult:
        reference = self.reference
        counters = QueryCounters()
        details = policy_details()
        query, admitted, reason = reference.admit(query, counters, details)
        if admitted is None:
            return ScopedResult(reason, None, counters, details)
        version, contract, tag = admitted
        location = reference._lookup(query.key, counters)
        if location is None:
            return ScopedResult("not_found", None, counters, details)
        chunk, slot = location
        scope_key, reason = reference.request_key(query, version, chunk, reference.labels[chunk], contract, tag)
        if scope_key is None:
            return ScopedResult(reason, None, counters, details)
        return self.activate(query, counters, details, chunk, slot, scope_key)

    def activate(self, query, counters, details, chunk, slot, scope_key) -> ScopedResult:
        request = {
            "scope_key": base64.b64encode(scope_key).decode("ascii"),
            "fixture_chunk": base64.b64encode(b"".join(self.chunks[chunk])).decode("ascii"),
            "slot": slot,
        }
        process = self.runner(
            ["dotnet", str(self.bridge)], input=json.dumps(request) + "\n",
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=15, check=True,
        )
        observed = json.loads(process.stdout)
        response = bytearray(base64.b64decode(observed.pop("response"), validate=True))
        if len(response) != RECORD_SIZE or response[:KEY_SIZE] != query.key:
            raise RuntimeError("native activation returned the wrong synthetic record")
        merge_native_counters(counters, observed)
        counters.returned_bytes = len(response)
        counters.returned_markers = len(set(MARKER_PATTERN.findall(response)))
        counters.decrypted_units.add("native/authenticated-chunk")
        counters.full_source_decryptions = int(self.reference.chunk_count == 1)
        return ScopedResult("ok", response, counters, details)


def merge_native_counters(counters: QueryCounters, observed: dict) -> None:
    for field in (
        "index_bytes_read", "source_bytes_read", "ciphertext_bytes_submitted",
        "plaintext_bytes_written", "authenticated_plaintext_bytes", "residual_markers",
    ):
        setattr(counters, field, getattr(counters, field) + observed.get(field, 0))
    for field in ("peak_tracked_plaintext_bytes", "peak_readable_markers"):
        setattr(counters, field, max(getattr(counters, field), observed[field]))


def report(result: ScopedResult) -> dict:
    counters = result.counters
    return {
        "status": result.status,
        "response_sha256": hashlib.sha256(result.response).hexdigest(),
        "returned_bytes": counters.returned_bytes,
        "authenticated_plaintext_bytes": counters.authenticated_plaintext_bytes,
        "protected_source_bytes_read": counters.source_bytes_read,
        **result.details,
    }


def run(bridge: Path, runner=subprocess.run, count: int = DEFAULT_RECORDS) -> dict:
    fixture = generate(DEFAULT_SEED, count)
    queries = query_manifest(fixture)
    answers = oracle(fixture, queries)
    baseline = PathBScoped(fixture, key_scope="region")
    native = NativeActivation(baseline, fixture.records, bridge, runner)
    cases = []
    for query, answer in zip(queries, answers, strict=True):
        readings = {}
        for name, path in (("B_scoped", baseline), ("C_native_activation_only", native)):
            result = path.query(query)
            observed = report(result)
            if (
                observed["status"] != answer["status"]
                or observed["response_sha256"] != answer["response_sha256"]
                or observed["returned_bytes"] != answer["response_bytes"]
                or (answer["status"] != "ok" and (
                    observed["protected_source_bytes_read"] or observed["authenticated_plaintext_bytes"]
                ))
            ):
                raise RuntimeError(f"{name} disagreed with the oracle on {query.query_id}")
            readings[name] = {**observed, **result.counters.as_dict()}
            readings[name].pop("elapsed_ns")
        cases.append({"query_id": query.query_id, "case": query.case, "paths": readings})
    return {"fixture_sha256": fixture.digest(), "source_sha256": SOURCE_SHA256, "cases": cases}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vsec-source", type=Path, required=True, help="local VsecIndexPackReader.cs")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="vsec-native-") as directory:
        try:
            bridge = build_bridge(args.vsec_source, Path(directory))
            print(json.dumps(run(bridge), indent=2))
        except subprocess.CalledProcessError as error:
            if error.stdout and error.cmd[:2] == ["dotnet", "build"]:
                parser.exit(2, error.stdout)
            parser.exit(2, "Native VSEC synthetic activation failed.\n")
        except (OSError, ValueError, RuntimeError) as error:
            parser.exit(2, f"{error}\n")


if __name__ == "__main__":
    main()
