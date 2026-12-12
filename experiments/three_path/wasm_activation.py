"""Run a WebAssembly module from a scoped-reference container without opening the rest of it.

The module travels as its own encrypted unit. Its SHA-256 measurement is part of
the usage contract. One activation:

1. asks the custodian for the module key under the same release rule as data
   (contract tag, time window, region, presence and attestation);
2. decrypts only the module unit, checks its measurement against the contract
   and refuses a module that imports anything from the host;
3. asks the custodian for the key of the one chunk that holds the record;
4. copies that record into the module's own linear memory, runs the module
   and returns only its 4-byte result;
5. zeroes the record in the module memory and in the harness buffers.

Measurement scope: harness buffers, the module's linear memory, and file opens
for writing that pass through Python's audit hooks. Writes made natively by the
wasmtime runtime, and plaintext inside OpenSSL or wasmtime, are not observed.
"""

from __future__ import annotations

import hashlib
import importlib.metadata
import json
import os
import sys
import time
from dataclasses import replace
from pathlib import Path

import wasmtime
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .fixture import KEY_SIZE, MARKER_PATTERN, RECORD_SIZE, Fixture, Query, canonical_digest, oracle, query_manifest
from .instrumentation import GCM_TAG_SIZE, BufferTracker, QueryCounters, decrypt_into
from .scoped import PathBScoped, default_contract, extract_record

MODULE_UNIT = 0xFFFFFFFF
MODULE_LABEL = b"module"
MODULE_SOURCE = Path(__file__).with_name("usage_tier.wat")
ENTRY_POINT = "usage_tier"
RESULT_BYTES = 4

_WATCH = {"active": False, "writes": []}


def _audit(event: str, args) -> None:
    if not _WATCH["active"] or event != "open":
        return
    path, mode, flags = args
    writing = bool(mode and any(c in mode for c in "wax+"))
    writing = writing or bool(flags and flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_APPEND))
    if writing:
        _WATCH["writes"].append(str(path))


sys.addaudithook(_audit)


def compile_module(source: str | None = None) -> bytes:
    return bytes(wasmtime.wat2wasm(source if source is not None else MODULE_SOURCE.read_text()))


def usage_tier(record: bytes) -> int:
    """Reference implementation of the module, used to build the expected answers."""
    payload = record.split(b"=", 2)
    if len(payload) < 3:
        return -1
    digits = b""
    for value in payload[2]:
        if not 48 <= value <= 57:
            break
        digits += bytes([value])
    usage = int(digits or b"0")
    return 0 if usage < 1000 else 1 if usage < 10000 else 2


def expected_answers(fixture: Fixture, queries) -> tuple[dict, ...]:
    table = {record[:KEY_SIZE]: record for record in fixture.records}
    answers = []
    for answer, query in zip(oracle(fixture, queries), queries):
        answer = dict(answer)
        if answer["status"] == "ok":
            result = usage_tier(table[query.key]).to_bytes(RESULT_BYTES, "little", signed=True)
            answer["response_bytes"] = len(result)
            answer["response_sha256"] = hashlib.sha256(result).hexdigest()
        answers.append(answer)
    return tuple(answers)


class ModuleResult:
    def __init__(self, status: str, response: bytearray | None, counters: QueryCounters, details: dict) -> None:
        self.status = status
        self.response = bytes(response) if response is not None else b""
        self.counters = counters
        self.details = details


class WasmActivation:
    name = "B_scoped_wasm_module"

    def __init__(self, fixture: Fixture, module: bytes | None = None, contract_module: bytes | None = None) -> None:
        """module is what the container carries; contract_module is what the contract measures (default: same)."""
        module = module if module is not None else compile_module()
        measured = contract_module if contract_module is not None else module
        contract = replace(
            default_contract(fixture), contract_id="fixture-contract-wasm",
            module_sha256=hashlib.sha256(measured).hexdigest(),
        )
        self.path = PathBScoped(fixture, contract=contract)
        self.version = fixture.version
        key = self.path.custodian.unit_key(self.path.contract_digest, fixture.version, MODULE_LABEL)
        sealed = AESGCM(key).encrypt(
            self.path.nonce(MODULE_UNIT), module, self.path.scoped_aad(fixture.version, MODULE_UNIT),
        )
        self.path.store.put("S/module", sealed)
        self.engine = wasmtime.Engine()

    def query(self, query: Query, tracker: BufferTracker | None = None) -> ModuleResult:
        tracker = tracker or BufferTracker()
        counters = QueryCounters()
        details = {
            "module_ciphertext_bytes": 0, "data_ciphertext_bytes": 0, "custodian_releases": 0,
            "module_memory_peak_markers": 0, "module_memory_residual_markers": 0, "python_file_writes": 0,
            "embedded_policy_bytes_read": 0, "external_policy_bytes_read": 0,
        }
        started = time.perf_counter_ns()
        _WATCH["writes"] = []
        _WATCH["active"] = True
        try:
            status, response = self._run(query, tracker, counters, details)
        finally:
            _WATCH["active"] = False
        details["python_file_writes"] = len(_WATCH["writes"])
        tracker.finish(counters, response)
        counters.elapsed_ns = time.perf_counter_ns() - started
        return ModuleResult(status, response, counters, details)

    def _release(self, query, version, unit, label, contract, tag, details):
        key, reason = self.path.request_key(query, version, unit, label, contract, tag)
        details["custodian_releases"] += key is not None
        return key, reason, hashlib.sha256(contract).digest()

    def _run(self, query, tracker, counters, details):
        path, store = self.path, self.path.store
        query, admitted, reason = path.admit(query, counters, details)
        if admitted is None:
            return reason, None
        version, contract, tag = admitted
        location = path._lookup(query.key, counters)
        if location is None:
            return "not_found", None

        key, reason, digest = self._release(query, version, MODULE_UNIT, MODULE_LABEL, contract, tag, details)
        if key is None:
            return reason, None
        sealed = store.read("S/module", 0, store.size("S/module"), counters, "source")
        details["module_ciphertext_bytes"] = len(sealed) - GCM_TAG_SIZE
        aad = b"VSEC-3P|S|" + version.to_bytes(4, "big") + MODULE_UNIT.to_bytes(4, "big") + digest
        buffer = decrypt_into(key, path.nonce(MODULE_UNIT), aad, sealed[:-GCM_TAG_SIZE], sealed[-GCM_TAG_SIZE:],
                              tracker, counters, "S/module")
        if buffer is None:
            return "module_integrity_error", None
        module_bytes = bytes(buffer.data[: buffer.filled])
        tracker.release(buffer)
        terms_hash = json.loads(contract).get("module_sha256", "")
        if hashlib.sha256(module_bytes).hexdigest() != terms_hash:
            return "module_measurement_mismatch", None
        module = wasmtime.Module(self.engine, module_bytes)
        if module.imports:
            return "module_has_imports", None

        chunk, slot = location
        key, reason, digest = self._release(query, version, chunk, path.labels[chunk], contract, tag, details)
        if key is None:
            return reason, None
        offset, length = path.offsets[chunk]
        sealed = store.read("B/source", offset, length, counters, "source")
        details["data_ciphertext_bytes"] = len(sealed) - GCM_TAG_SIZE
        buffer = decrypt_into(key, path.nonce(chunk), path.scoped_aad(version, chunk), sealed[:-GCM_TAG_SIZE],
                              sealed[-GCM_TAG_SIZE:], tracker, counters, f"S/chunk/{chunk}")
        if buffer is None:
            return "integrity_error", None
        record = tracker.allocate(RECORD_SIZE)
        view = memoryview(buffer.data)[: buffer.filled]
        try:
            extracted = extract_record(view, slot, query.key)
        finally:
            view.release()
        tracker.release(buffer)
        if extracted is None:
            return "integrity_error", None
        record.data[:] = extracted
        record.filled = RECORD_SIZE
        extracted[:] = bytearray(RECORD_SIZE)

        store_ = wasmtime.Store(self.engine)
        instance = wasmtime.Instance(store_, module, [])
        exports = instance.exports(store_)
        memory, entry = exports["memory"], exports[ENTRY_POINT]
        memory.write(store_, bytes(record.data), 0)
        details["module_memory_peak_markers"] = len(set(MARKER_PATTERN.findall(memory.read(store_, 0, memory.data_len(store_)))))
        tracker.snapshot(counters)
        result = entry(store_, 0, RECORD_SIZE)
        if tracker.zeroize:
            memory.write(store_, bytes(RECORD_SIZE), 0)
        details["module_memory_residual_markers"] = len(set(MARKER_PATTERN.findall(memory.read(store_, 0, memory.data_len(store_)))))
        tracker.release(record)
        return "ok", bytearray(int(result).to_bytes(RESULT_BYTES, "little", signed=True))


IMPORTING_MODULE = """
(module
  (import "wasi_snapshot_preview1" "fd_write" (func $fd_write (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (func (export "usage_tier") (param i32 i32) (result i32) (i32.const 0)))
"""


def watch_writes(action) -> int:
    """Positive control for the audit hook: count Python-level writes made by action()."""
    _WATCH["writes"] = []
    _WATCH["active"] = True
    try:
        action()
    finally:
        _WATCH["active"] = False
    return len(_WATCH["writes"])


def run_module_checks(fixture: Fixture, zeroize: bool = True) -> dict:
    queries = query_manifest(fixture)
    expected = expected_answers(fixture, queries)
    activation = WasmActivation(fixture)
    mismatches, peak_markers, residual, writes, returned_markers = [], 0, 0, 0, 0
    data_bytes, tier_counts = [], {}
    for query, answer in zip(queries, expected):
        result = activation.query(query, BufferTracker(zeroize=zeroize))
        if result.status == "ok":
            tier = str(int.from_bytes(result.response, "little", signed=True))
            tier_counts[tier] = tier_counts.get(tier, 0) + 1
        observed = {"status": result.status, "response_bytes": len(result.response),
                    "response_sha256": hashlib.sha256(result.response).hexdigest()}
        if any(observed[k] != answer[k] for k in observed):
            mismatches.append({"query_id": query.query_id, "expected": answer, "observed": observed})
        peak_markers = max(peak_markers, result.details["module_memory_peak_markers"])
        residual += result.details["module_memory_residual_markers"] + result.counters.residual_markers
        writes += result.details["python_file_writes"]
        returned_markers += result.counters.returned_markers
        if result.status == "ok":
            data_bytes.append(result.details["data_ciphertext_bytes"])

    hit = next(q for q in queries if q.case == "authorized_hit")
    original = compile_module()
    other = compile_module(MODULE_SOURCE.read_text().replace("(i32.const 1000)", "(i32.const 1)"))
    importing = compile_module(IMPORTING_MODULE)
    tampered = WasmActivation(fixture)
    tampered.path.store.flip_byte("S/module", 0)

    def outcome(result: ModuleResult) -> dict:
        return {"status": result.status, "module_ciphertext_bytes": result.details["module_ciphertext_bytes"],
                "data_ciphertext_bytes": result.details["data_ciphertext_bytes"], "returned_bytes": len(result.response)}

    checks = {
        "valid_module": outcome(activation.query(hit)),
        "module_ciphertext_modified": outcome(tampered.query(hit)),
        "module_replaced_contract_unchanged": outcome(WasmActivation(fixture, other, contract_module=original).query(hit)),
        "module_with_host_import": outcome(WasmActivation(fixture, importing).query(hit)),
    }
    return {
        "module_sha256": hashlib.sha256(original).hexdigest(),
        "module_bytes": len(original),
        "wasmtime": importlib.metadata.version("wasmtime"),
        "agreement_with_expected": not mismatches,
        "mismatches": mismatches,
        "expected_answers_sha256": canonical_digest(list(expected)),
        "tier_counts": tier_counts,
        "max_records_in_module_memory": peak_markers,
        "returned_markers": returned_markers,
        "residual_markers_after_activation": residual,
        "python_file_writes": writes,
        "data_ciphertext_bytes_per_hit": sorted(set(data_bytes)),
        "checks": checks,
        "scope_note": (
            "Measured: harness buffers, module linear memory, Python-level file opens for writing. "
            "Not measured: native writes and internal copies inside wasmtime or OpenSSL."
        ),
    }
