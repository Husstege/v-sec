"""Scoped reference: path B with scoped keys, a bound contract and custodian-controlled key release.

This is the single reference that path C must match or beat. It keeps path B's
plaintext index and varies two settings:

* key_scope="chunk": every chunk has its own key, chunks follow fixture order
  as in path B; key_scope="region": records are grouped by region, chunks never
  span regions, and all chunks of a region share one key domain;
* placement="embedded": the contract travels inside the container;
  placement="external": the same contract is held outside it. Both placements
  share the identical ciphertext and index.

A custodian derives every unit key with HKDF-SHA-256 from its master key, the
contract digest, the version and the unit label. The contract is bound to the
custodian through an HMAC tag and to every chunk through the associated data.
Before any index lookup, the contract must verify, belong to this container and
version, cover the region, and its half-open window [not_before, not_after) must
contain the time. When the custodian has its own clock, that time replaces the
time claimed in the request. The custodian then releases one unit key only with
a presence assertion and, when the contract names a code measurement, an
attestation report, each bound to this action through a single-use challenge.

Presence and attestation are simulated with Ed25519 software keys. They model
the binding of a WebAuthn assertion and of a vendor-signed measurement to a
challenge. They are no FIDO or TEE implementation and provide no isolation.
Real authenticators and attestation schemes sign with ECDSA or EdDSA, which
are candidates for post-quantum migration.
"""

from __future__ import annotations

import hashlib
import hmac
import inspect
import json
import os
import time
from collections import Counter
from copy import copy
from dataclasses import asdict, dataclass, replace

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .fixture import (
    KEY_SIZE, MARKER_PATTERN, RECORD_SIZE, REGION_SIZE, REGIONS, Fixture, Query, Scope, authorize, query_manifest,
)
from .instrumentation import GCM_TAG_SIZE, BufferTracker, QueryCounters, Store, decrypt_into
from .paths import CHUNK_RECORDS, PathB, Result

KEY_SCOPES = ("chunk", "region")
PLACEMENTS = ("embedded", "external")
CONTRACT_TAG_SIZE = 32


@dataclass(frozen=True)
class Contract:
    contract_id: str
    container_id: str
    version: int
    regions: tuple[str, ...]
    not_before: int
    not_after: int
    requires_presence: bool
    code_sha256: str = ""
    module_sha256: str = ""

    def encode(self) -> bytes:
        values = asdict(self)
        if not values["module_sha256"]:
            del values["module_sha256"]
        return json.dumps(values, sort_keys=True, separators=(",", ":")).encode()

    @staticmethod
    def decode(blob: bytes) -> "Contract | None":
        try:
            values = json.loads(blob)
            values["regions"] = tuple(values["regions"])
            contract = Contract(**values)
        except (UnicodeDecodeError, ValueError, TypeError, KeyError):
            return None
        if contract.not_after <= contract.not_before:
            return None
        return contract


def extract_record(plaintext: memoryview, slot: int, key: bytes) -> bytearray | None:
    """The only code that handles decrypted chunk plaintext; its source is the attested measurement."""
    start = slot * RECORD_SIZE
    if plaintext[start : start + KEY_SIZE] != key:
        return None
    return bytearray(plaintext[start : start + RECORD_SIZE])


EXTRACTION_CODE = inspect.getsource(extract_record).encode()
EXTRACTION_MEASUREMENT = hashlib.sha256(EXTRACTION_CODE).hexdigest()


def default_contract(fixture: Fixture, container_id: str = "") -> Contract:
    return Contract(
        "fixture-contract-1", container_id, fixture.version, REGIONS, 0, 1_000_000, True, EXTRACTION_MEASUREMENT,
    )


def action_bytes(contract_digest: bytes, query: Query, version: int, unit: int) -> bytes:
    return b"|".join([b"VSEC-3P-action", contract_digest, query.key, version.to_bytes(4, "big"), unit.to_bytes(4, "big")])


def challenge_bytes(nonce: bytes, action: bytes) -> bytes:
    return hashlib.sha256(nonce + action).digest()


def attestation_bytes(nonce: bytes, action: bytes, measurement: str) -> bytes:
    return hashlib.sha256(b"VSEC-3P-attestation|" + nonce + action + measurement.encode()).digest()


class SoftwareAuthenticator:
    """Stands in for a user who confirms each action. Signs whatever challenge it is shown."""

    def __init__(self) -> None:
        self._key = Ed25519PrivateKey.generate()
        self.public_key = self._key.public_key()
        self.signatures = 0

    def assert_presence(self, nonce: bytes, action: bytes) -> tuple[bytes, bytes]:
        self.signatures += 1
        return nonce, self._key.sign(challenge_bytes(nonce, action))


class SimulatedVendor:
    """Stands in for the hardware vendor whose key signs attestation reports."""

    def __init__(self) -> None:
        self._key = Ed25519PrivateKey.generate()
        self.public_key = self._key.public_key()

    def enclave(self, code: bytes) -> "SimulatedEnclave":
        return SimulatedEnclave(code, self._key)


class SimulatedEnclave:
    """Reports the measurement of the code it was loaded with. Provides no isolation."""

    def __init__(self, code: bytes, vendor_key: Ed25519PrivateKey) -> None:
        self.measurement = hashlib.sha256(code).hexdigest()
        self._vendor_key = vendor_key

    def attest(self, nonce: bytes, action: bytes) -> tuple[bytes, str, bytes]:
        return nonce, self.measurement, self._vendor_key.sign(attestation_bytes(nonce, action, self.measurement))


class Custodian:
    """Holds the master key, checks contracts and releases at most one unit key per approved request.

    clock=None trusts the time claimed in the request; pass a callable to model a
    custodian with its own trusted clock.
    """

    def __init__(self, clock=None) -> None:
        self._master = AESGCM.generate_key(bit_length=256)
        self._mac_key = os.urandom(32)
        self._pending: dict[bytes, tuple[str, bytes]] = {}
        self._authenticator = None
        self._vendor = None
        self.clock = clock
        self.releases = 0
        self.refusals: Counter = Counter()

    def register(self, authenticator: SoftwareAuthenticator) -> None:
        self._authenticator = authenticator.public_key

    def register_vendor(self, vendor: SimulatedVendor) -> None:
        self._vendor = vendor.public_key

    def now(self, query: Query) -> int:
        return query.at if self.clock is None else self.clock()

    def seal_contract(self, contract: bytes) -> bytes:
        return hmac.new(self._mac_key, b"VSEC-3P-contract|" + contract, hashlib.sha256).digest()

    def unit_key(self, contract_digest: bytes, version: int, label: bytes) -> bytes:
        info = b"VSEC-3P|unit-key|" + contract_digest + version.to_bytes(4, "big") + label
        return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(self._master)

    def challenge(self, action: bytes, kind: str = "presence") -> bytes:
        nonce = os.urandom(16)
        self._pending[nonce] = (kind, action)
        return nonce

    def _take(self, nonce: bytes, kind: str) -> bytes | None:
        entry = self._pending.pop(nonce, None)
        if entry is None or entry[0] != kind:
            return None
        return entry[1]

    def _refuse(self, reason: str):
        self.refusals[reason] += 1
        return None, reason

    def check_contract(self, contract: bytes, tag: bytes, query: Query, version: int, container_id: str):
        if len(tag) != CONTRACT_TAG_SIZE or not hmac.compare_digest(tag, self.seal_contract(contract)):
            return self._refuse("contract_invalid")
        terms = Contract.decode(contract)
        if terms is None:
            return self._refuse("contract_invalid")
        if terms.container_id != container_id or terms.version != version:
            return self._refuse("contract_binding")
        now = self.now(query)
        if now < terms.not_before:
            return self._refuse("contract_not_yet_valid")
        if now >= terms.not_after:
            return self._refuse("contract_expired")
        if query.region not in terms.regions:
            return self._refuse("contract_scope")
        return terms, "valid"

    def release(self, contract: bytes, tag: bytes, query: Query, version: int, container_id: str,
                unit: int, label: bytes, assertion, attestation=None):
        terms, reason = self.check_contract(contract, tag, query, version, container_id)
        if terms is None:
            return None, reason
        digest = hashlib.sha256(contract).digest()
        action = action_bytes(digest, query, version, unit)
        if terms.requires_presence:
            if assertion is None or self._authenticator is None:
                return self._refuse("presence_missing")
            nonce, signature = assertion
            expected = self._take(nonce, "presence")
            if expected is None:
                return self._refuse("presence_replayed_or_unknown")
            if expected != action:
                return self._refuse("presence_wrong_action")
            try:
                self._authenticator.verify(signature, challenge_bytes(nonce, action))
            except InvalidSignature:
                return self._refuse("presence_invalid")
        if terms.code_sha256:
            if attestation is None or self._vendor is None:
                return self._refuse("attestation_missing")
            nonce, measurement, signature = attestation
            expected = self._take(nonce, "attestation")
            if expected is None:
                return self._refuse("attestation_replayed_or_unknown")
            if expected != action:
                return self._refuse("attestation_wrong_action")
            try:
                self._vendor.verify(signature, attestation_bytes(nonce, action, measurement))
            except InvalidSignature:
                return self._refuse("attestation_invalid")
            if not hmac.compare_digest(measurement, terms.code_sha256):
                return self._refuse("attestation_measurement_mismatch")
        self.releases += 1
        return self.unit_key(digest, version, label), "released"


class ScopedResult(Result):
    def __init__(self, status: str, response: bytearray | None, counters: QueryCounters, details: dict) -> None:
        super().__init__(status, response, counters)
        self.details = details


def chunk_layout(records, key_scope: str, chunk_records: int = CHUNK_RECORDS) -> list[list[bytes]]:
    """Records per chunk in the order the scoped reference encrypts them."""
    groups = [list(records)] if key_scope == "chunk" else [
        [r for r in records if r[:REGION_SIZE].decode("ascii") == region] for region in REGIONS
    ]
    return [group[i : i + chunk_records] for group in groups for i in range(0, len(group), chunk_records)]


def policy_details() -> dict:
    return {"embedded_policy_bytes_read": 0, "external_policy_bytes_read": 0}


class PathBScoped(PathB):
    """The scoped reference. See the module docstring for the two settings."""

    def __init__(self, fixture: Fixture, contract: Contract | None = None, custodian: Custodian | None = None,
                 authenticator: SoftwareAuthenticator | None = None, chunk_records: int = CHUNK_RECORDS,
                 enclave_code: bytes = EXTRACTION_CODE, key_scope: str = "chunk", placement: str = "embedded",
                 container_id: str | None = None) -> None:
        if key_scope not in KEY_SCOPES or placement not in PLACEMENTS:
            raise ValueError("unknown key_scope or placement")
        self.key_scope, self.placement = key_scope, placement
        self.name = f"B_scoped_{key_scope}_{placement}"
        self.custodian = custodian or Custodian()
        self.authenticator = authenticator or SoftwareAuthenticator()
        self.custodian.register(self.authenticator)
        self.presence = self.authenticator.assert_presence
        self.vendor = SimulatedVendor()
        self.custodian.register_vendor(self.vendor)
        self.enclave = self.vendor.enclave(enclave_code)
        self.attest = self.enclave.attest
        self.store = Store()
        self.key = None
        self.chunk_records = chunk_records
        self.version = fixture.version
        self.container_id = container_id or os.urandom(16).hex()
        terms = replace(contract or default_contract(fixture), container_id=self.container_id).encode()
        self.contract_digest = hashlib.sha256(terms).digest()

        chunks = chunk_layout(fixture.records, key_scope, chunk_records)
        self.chunk_count = len(chunks)
        self.labels = [
            b"chunk" + index.to_bytes(4, "big") if key_scope == "chunk" else b"region" + members[0][:REGION_SIZE]
            for index, members in enumerate(chunks)
        ]
        sealed_chunks, self.offsets, entries = [], [], []
        position = 0
        for chunk, members in enumerate(chunks):
            key = self.custodian.unit_key(self.contract_digest, fixture.version, self.labels[chunk])
            sealed = AESGCM(key).encrypt(self.nonce(chunk), b"".join(members), self.scoped_aad(fixture.version, chunk))
            self.offsets.append((position, len(sealed)))
            position += len(sealed)
            sealed_chunks.append(sealed)
            for slot, record in enumerate(members):
                entries.append(record[:KEY_SIZE] + chunk.to_bytes(4, "big") + slot.to_bytes(2, "big"))
        entries.sort()
        self.entry_count = len(entries)
        tag = self.custodian.seal_contract(terms)
        self.external_contract = None
        if placement == "embedded":
            self.store.put("S/contract", terms)
            self.store.put("S/contract_tag", tag)
        else:
            self.external_contract = (terms, tag)
        self.store.put("B/meta", fixture.version.to_bytes(4, "big") + self.entry_count.to_bytes(4, "big"))
        self.store.put("B/index", b"".join(entries))
        self.store.put("B/source", b"".join(sealed_chunks))

    def with_placement(self, placement: str) -> "PathBScoped":
        """The same container, ciphertext, keys and custodian with the contract moved in or out."""
        if placement not in PLACEMENTS:
            raise ValueError("unknown placement")
        terms, tag = self.read_contract(QueryCounters(), policy_details())
        other = copy(self)
        other.placement = placement
        other.name = f"B_scoped_{self.key_scope}_{placement}"
        other.store = Store()
        for name, blob in self.store._blobs.items():
            if not name.startswith("S/contract"):
                other.store.put(name, bytes(blob))
        other.external_contract = None
        if placement == "embedded":
            other.store.put("S/contract", terms)
            other.store.put("S/contract_tag", tag)
        else:
            other.external_contract = (terms, tag)
        return other

    def scoped_aad(self, version: int, chunk: int) -> bytes:
        return b"VSEC-3P|S|" + version.to_bytes(4, "big") + chunk.to_bytes(4, "big") + self.contract_digest

    def read_contract(self, counters: QueryCounters, details: dict) -> tuple[bytes, bytes]:
        if self.placement == "external":
            terms, tag = self.external_contract
            details["external_policy_bytes_read"] += len(terms) + len(tag)
            return terms, tag
        terms = self.store.read("S/contract", 0, self.store.size("S/contract"), counters, "metadata")
        tag = self.store.read("S/contract_tag", 0, self.store.size("S/contract_tag"), counters, "metadata")
        details["embedded_policy_bytes_read"] += len(terms) + len(tag)
        return terms, tag

    def request_key(self, query: Query, version: int, unit: int, label: bytes, contract: bytes, tag: bytes):
        digest = hashlib.sha256(contract).digest()
        action = action_bytes(digest, query, version, unit)
        return self.custodian.release(
            contract, tag, query, version, self.container_id, unit, label,
            self.presence(self.custodian.challenge(action, "presence"), action),
            self.attest(self.custodian.challenge(action, "attestation"), action),
        )

    def sealed_units(self):
        blob = self.store._blobs["B/source"]
        return [
            (f"S/chunk/{chunk}", self.nonce(chunk), self.scoped_aad(self.version, chunk), bytes(blob[offset : offset + length]))
            for chunk, (offset, length) in enumerate(self.offsets)
        ]

    def compromised_key(self, chunk: int = 0) -> bytes:
        return self.custodian.unit_key(self.contract_digest, self.version, self.labels[chunk])

    def query(self, query: Query, tracker: BufferTracker | None = None, authorization: str = "before_routing") -> ScopedResult:
        tracker = tracker or BufferTracker()
        counters = QueryCounters()
        details = policy_details()
        started = time.perf_counter_ns()
        status, response = self._run_scoped(query, tracker, counters, details)
        tracker.finish(counters, response)
        counters.elapsed_ns = time.perf_counter_ns() - started
        return ScopedResult(status, response, counters, details)

    def admit(self, query: Query, counters: QueryCounters, details: dict):
        """Checks shared by data and module activations, all before any index lookup."""
        query = replace(query, at=self.custodian.now(query))
        if not authorize(query):
            return query, None, "denied"
        version = int.from_bytes(self.store.read("B/meta", 0, 8, counters, "metadata")[:4], "big")
        if version != query.expected_version:
            return query, None, "stale_version"
        contract, tag = self.read_contract(counters, details)
        terms, reason = self.custodian.check_contract(contract, tag, query, version, self.container_id)
        if terms is None:
            return query, None, reason
        return query, (version, contract, tag), "admitted"

    def _run_scoped(self, query, tracker, counters, details):
        query, admitted, reason = self.admit(query, counters, details)
        if admitted is None:
            return reason, None
        version, contract, tag = admitted
        location = self._lookup(query.key, counters)
        if location is None:
            return "not_found", None
        chunk, slot = location
        key, reason = self.request_key(query, version, chunk, self.labels[chunk], contract, tag)
        if key is None:
            return reason, None
        offset, length = self.offsets[chunk]
        sealed = self.store.read("B/source", offset, length, counters, "source")
        digest = hashlib.sha256(contract).digest()
        aad = b"VSEC-3P|S|" + version.to_bytes(4, "big") + chunk.to_bytes(4, "big") + digest
        buffer = decrypt_into(key, self.nonce(chunk), aad, sealed[:-GCM_TAG_SIZE], sealed[-GCM_TAG_SIZE:],
                              tracker, counters, f"S/chunk/{chunk}")
        if buffer is None:
            return "integrity_error", None
        counters.full_source_decryptions += int(self.chunk_count == 1)
        view = memoryview(buffer.data)[: buffer.filled]
        try:
            response = extract_record(view, slot, query.key)
        finally:
            view.release()
        if response is None:
            return "integrity_error", None
        return "ok", response


def key_compromise(path) -> dict:
    """Treat one key as leaked and count the records it opens from the stored ciphertext.

    Only aggregate counts leave this function; keys and plaintext are not exported.
    """
    key = path.compromised_key()
    opened, markers, regions = 0, set(), set()
    units = path.sealed_units()
    for _, nonce, aad, sealed in units:
        try:
            plaintext = bytearray(AESGCM(key).decrypt(nonce, sealed, aad))
        except InvalidTag:
            continue
        opened += 1
        markers.update(match.group(0) for match in MARKER_PATTERN.finditer(plaintext))
        regions.update(bytes(plaintext[start : start + REGION_SIZE]) for start in range(0, len(plaintext), RECORD_SIZE))
        plaintext[:] = bytearray(len(plaintext))
    return {"units": len(units), "units_opened": opened, "records_readable": len(markers), "regions_readable": len(regions)}


def _outcome(result) -> dict:
    return {
        "status": result.status,
        "index_bytes_read": result.counters.index_bytes_read,
        "ciphertext_bytes_submitted": result.counters.ciphertext_bytes_submitted,
        "returned_bytes": result.counters.returned_bytes,
    }


def _intended_action(path: PathBScoped, query: Query) -> bytes:
    chunk, _ = path._lookup(query.key, QueryCounters())
    contract, _ = path.read_contract(QueryCounters(), policy_details())
    return action_bytes(hashlib.sha256(contract).digest(), query, path.version, chunk)


def condition_checks(fixture: Fixture) -> dict:
    """Each check changes one condition and records whether a new activation is refused before decryption."""
    hits = [query for query in query_manifest(fixture) if query.case == "authorized_hit"]
    first, second = hits[0], hits[1]
    checks = {}

    checks["control_valid_contract"] = _outcome(PathBScoped(fixture).query(first))

    path = PathBScoped(fixture)
    terms = Contract.decode(bytes(path.store._blobs["S/contract"]))
    path.store.put("S/contract", replace(terms, not_after=10**12).encode())
    checks["contract_modified_in_container"] = _outcome(path.query(first))

    custodian = Custodian()
    path, other = PathBScoped(fixture, custodian=custodian), PathBScoped(fixture, custodian=custodian)
    for name in ("S/contract", "S/contract_tag"):
        path.store.put(name, bytes(other.store._blobs[name]))
    checks["authentic_contract_of_other_container"] = _outcome(path.query(first))

    window = replace(default_contract(fixture), contract_id="fixture-contract-window", not_before=100, not_after=200)
    for placement in PLACEMENTS:
        for trusted_now in (99, 100, 199, 200):
            custodian = Custodian(clock=lambda now=trusted_now: now)
            path = PathBScoped(fixture, window, custodian, placement=placement)
            checks[f"window_{placement}_trusted_time_{trusted_now}"] = _outcome(path.query(first))

    # The contract window ends at 1000 and the true time is 2000; the request claims time 100.
    expired = replace(window, not_before=0, not_after=1000)
    claimed = Query("clock", "clock_rollback", first.region, first.record_id, Scope((first.region,), 10**6), 100, fixture.version)
    checks["window_expired_custodian_clock"] = _outcome(PathBScoped(fixture, expired, Custodian(clock=lambda: 2000)).query(claimed))
    checks["window_expired_but_local_time_claimed"] = _outcome(PathBScoped(fixture, expired).query(claimed))
    scope_expired = replace(claimed, scope=Scope((first.region,), 1000))
    checks["path_B_scope_with_claimed_local_time"] = _outcome(PathB(fixture).query(scope_expired))

    narrowed = replace(default_contract(fixture), contract_id="fixture-contract-narrow",
                       regions=tuple(r for r in REGIONS if r != first.region))
    checks["region_outside_contract"] = _outcome(PathBScoped(fixture, narrowed).query(first))

    path = PathBScoped(fixture)
    path.presence = lambda nonce, action: None
    checks["presence_missing"] = _outcome(path.query(first))

    path = PathBScoped(fixture)
    captured = []
    honest = path.authenticator.assert_presence
    path.presence = lambda nonce, action: captured.append(honest(nonce, action)) or captured[-1]
    path.query(first)
    path.presence = lambda nonce, action: captured[0]
    checks["presence_replayed_same_action"] = _outcome(path.query(first))

    path = PathBScoped(fixture)
    intended = _intended_action(path, first)
    unused = path.authenticator.assert_presence(path.custodian.challenge(intended), intended)
    path.presence = lambda nonce, action: unused
    checks["presence_for_other_action"] = _outcome(path.query(second))

    modified = EXTRACTION_CODE.replace(b"return bytearray(", b"return bytearray(plaintext) or bytearray(")
    checks["attestation_modified_code"] = _outcome(PathBScoped(fixture, enclave_code=modified).query(first))

    path = PathBScoped(fixture)
    path.attest = lambda nonce, action: None
    checks["attestation_missing"] = _outcome(path.query(first))

    path = PathBScoped(fixture)
    path.attest = SimulatedVendor().enclave(EXTRACTION_CODE).attest
    checks["attestation_signed_by_untrusted_key"] = _outcome(path.query(first))

    path = PathBScoped(fixture)
    reports = []
    honest_attest = path.enclave.attest
    path.attest = lambda nonce, action: reports.append(honest_attest(nonce, action)) or reports[-1]
    path.query(first)
    path.attest = lambda nonce, action: reports[0]
    checks["attestation_replayed_same_action"] = _outcome(path.query(first))

    path = PathBScoped(fixture)
    intended = _intended_action(path, first)
    unused_report = path.enclave.attest(path.custodian.challenge(intended, "attestation"), intended)
    path.attest = lambda nonce, action: unused_report
    checks["attestation_for_other_action"] = _outcome(path.query(second))

    return {
        "checks": checks,
        "custodian_note": "Refusals apply to new activations. A response released earlier stays with its recipient.",
        "presence_note": "Simulated Ed25519 assertion bound to a single-use challenge; not a FIDO implementation.",
        "attestation_note": (
            "Simulated vendor-signed measurement of the extraction function, bound to a single-use challenge. "
            "It tests the custodian's release rule only and provides no isolation."
        ),
        "attested_measurement": EXTRACTION_MEASUREMENT,
    }


def placement_comparison(fixture: Fixture) -> dict:
    """Same ciphertext, index, keys and custodian with the contract inside or outside the container."""
    first = next(query for query in query_manifest(fixture) if query.case == "authorized_hit")
    report = {}
    for key_scope in KEY_SCOPES:
        embedded = PathBScoped(fixture, key_scope=key_scope)
        external = embedded.with_placement("external")
        shared = all(
            embedded.store._blobs[name] == external.store._blobs[name] for name in ("B/meta", "B/index", "B/source")
        )
        rows = {}
        for variant in (embedded, external):
            result = variant.query(first)
            rows[variant.placement] = {
                **_outcome(result),
                "response_sha256": hashlib.sha256(result.response).hexdigest(),
                **result.details,
            }
        report[key_scope] = {"identical_ciphertext_and_index": shared, "placements": rows}
    return report
