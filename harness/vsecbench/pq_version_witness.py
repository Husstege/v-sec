"""Rollback protection that survives a restart of the role host.

ManifestRelease keeps the highest accepted manifest version in process memory.
After a restart that memory is empty, and an older manifest whose latest-version
assertion is still inside its validity interval (or appears to be, when the
host clock is set back) is accepted again. Two remedies are modelled here:

  PersistentManifestRelease  the role host writes the highest version to its
                             own state file and reads it at start. Survives a
                             restart; does not survive restoring that file from
                             a backup, which the host cannot tell from a normal
                             start.
  WitnessedManifestRelease   the highest version is held by a separate version
                             witness with its own state. At the first acceptance
                             after a start, and whenever a manifest differs from
                             the one in memory, the role host asks the witness
                             for a statement over the current version, signed
                             with ML-DSA-65 and bound to a fresh nonce. A manifest
                             that is not the witnessed current one is refused.

The witness learns of a new version from the publisher (the same signed
latest-version assertion the role hosts see) and refuses to go back. Restoring
or compromising the witness itself is outside this model.
"""

from __future__ import annotations

import json
import os
from hmac import compare_digest
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey, MLDSA65PublicKey

from .pq_manifest import Header, Latest, ManifestDenied, ManifestRelease, SignedManifest, _digest, _text, _uint

_ATTEST_DOMAIN = b"VSEC-PQ version attestation v1\x00"


def _attestation(dataset: str, version: int, manifest_hash: bytes, nonce: bytes) -> bytes:
    if not isinstance(nonce, bytes) or len(nonce) != 32:
        raise ManifestDenied("Expected a 32-byte nonce")
    return _ATTEST_DOMAIN + _text(dataset) + _uint(version) + _digest(manifest_hash) + nonce


class VersionWitness:
    """Separate party. Keeps the highest version per dataset; signs fresh statements about it."""

    def __init__(self, publisher: MLDSA65PublicKey):
        self._publisher = publisher
        self._key = MLDSA65PrivateKey.generate()
        self.public_key = self._key.public_key()
        self._current: dict[str, tuple[int, bytes]] = {}
        self.available = True
        self.attestations = 0

    def observe(self, latest: Latest) -> None:
        """The publisher announces a version. Lower versions and conflicting hashes are refused."""
        try:
            self._publisher.verify(latest.signature, latest.unsigned())
        except InvalidSignature as error:
            raise ManifestDenied("Invalid publisher signature") from error
        known = self._current.get(latest.dataset)
        if known is not None:
            if latest.version < known[0]:
                raise ManifestDenied("Witness refuses an older version")
            if latest.version == known[0] and not compare_digest(latest.manifest_hash, known[1]):
                raise ManifestDenied("Witness refuses a conflicting manifest for this version")
        self._current[latest.dataset] = (latest.version, latest.manifest_hash)

    def attest(self, dataset: str, nonce: bytes) -> tuple[int, bytes, bytes]:
        if not self.available:
            raise ManifestDenied("Version witness unavailable")
        if dataset not in self._current:
            raise ManifestDenied("Witness knows no version for this dataset")
        version, digest = self._current[dataset]
        self.attestations += 1
        return version, digest, self._key.sign(_attestation(dataset, version, digest, nonce))


class PersistentManifestRelease(ManifestRelease):
    """Highest version kept in a local state file of the role host."""

    def __init__(self, dataset: str, signer: MLDSA65PublicKey, state: Path):
        super().__init__(dataset, signer)
        self._state = Path(state)
        if self._state.exists():
            saved = json.loads(self._state.read_text(encoding="utf-8"))
            self._highest = Header(saved["dataset"], saved["version"], saved["count"], bytes.fromhex(saved["root"]))

    def _accept_version(self, manifest: SignedManifest, latest: Latest, now: int) -> Header:
        header = super()._accept_version(manifest, latest, now)
        tmp = self._state.with_suffix(".tmp")
        tmp.write_text(json.dumps({"dataset": header.dataset, "version": header.version, "count": header.count,
                                   "root": header.root.hex()}), encoding="utf-8")
        os.replace(tmp, self._state)
        return header


class WitnessedManifestRelease(ManifestRelease):
    """Accepts only the manifest the version witness currently names, checked with a fresh nonce."""

    def __init__(self, dataset: str, signer: MLDSA65PublicKey, witness: VersionWitness,
                 witness_key: MLDSA65PublicKey):
        super().__init__(dataset, signer)
        self._witness = witness
        self._witness_key = witness_key
        self.attestations_checked = 0

    def _accept_version(self, manifest: SignedManifest, latest: Latest, now: int) -> Header:
        header = manifest.header
        if self._highest is None or header != self._highest:
            nonce = os.urandom(32)
            version, digest, signature = self._witness.attest(header.dataset, nonce)
            try:
                self._witness_key.verify(signature, _attestation(header.dataset, version, digest, nonce))
            except InvalidSignature as error:
                raise ManifestDenied("Invalid version attestation") from error
            self.attestations_checked += 1
            if version != header.version or not compare_digest(digest, header.fingerprint()):
                raise ManifestDenied("Manifest is not the witnessed current version")
        return super()._accept_version(manifest, latest, now)


__all__ = ["VersionWitness", "PersistentManifestRelease", "WitnessedManifestRelease"]
