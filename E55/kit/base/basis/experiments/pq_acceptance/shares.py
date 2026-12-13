"""Use the phase-2 key boundary with the original synthetic ciphertext fixtures."""

from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

from harness.vsecbench.hybrid_wrap import provision
from harness.vsecbench.pq_manifest import Entry, Latest, ManifestDenied, ManifestRelease, ManifestTree, SignedManifest
from harness.vsecbench.pq_share_wrap import ObjectKind, ShareBinding, wrap_share
from harness.vsecbench.token_sim import SimToken


@dataclass
class Counts:
    manifests: int = 0
    envelopes: int = 0
    releases: int = 0
    denied: int = 0
    token_operations: int = 0


def ciphertext(blob):
    """Keep the original nonce and authenticated ciphertext together."""
    return b"".join(blob) if isinstance(blob, tuple) else blob


class FixtureShares:
    """Provision role shares at fixture setup, before processing requests."""

    def __init__(self, dataset, version, blobs, key_for_role, counts, *, kind=ObjectKind.FRAGMENT):
        self.counts = counts
        self._blobs = blobs
        self._tokens = {}
        self._wrapped = {}
        signer = MLDSA65PrivateKey.generate()
        for role, key_for in key_for_role.items():
            token = SimToken(f"{dataset}-{role.name}")
            recipient = provision(token)
            token.verify_pin("123456")
            self._tokens[role] = token, recipient, ManifestRelease(dataset, signer.public_key())
            for number, (slot, blob) in enumerate(blobs.items()):
                binding = ShareBinding(dataset, version, number, kind, "fixture", "v1",
                                       "acceptance", "software-token", role)
                wrapped = wrap_share(key_for(slot), recipient, binding)
                entry = Entry.from_storage(binding, recipient, ciphertext(blob), wrapped)
                self._wrapped[role, slot] = entry, wrapped
        self._tree = ManifestTree(dataset, version, (entry for entry, _ in self._wrapped.values()))
        self._manifest = SignedManifest.from_bytes(self._tree.sign(signer).encoded())
        self._latest = Latest.from_bytes(Latest.issue(self._manifest, 1, 100, signer).encoded())
        self.counts.manifests += 1
        self.counts.envelopes += len(self._wrapped)

    def release(self, role, slot, blob=None):
        entry, wrapped = self._wrapped[role, slot]
        token, recipient, verifier = self._tokens[role]
        before = token.operations
        try:
            result = verifier.release(
                self._manifest, self._latest, entry, self._tree.proof(entry),
                binding=entry.binding, ciphertext=ciphertext(self._blobs[slot] if blob is None else blob),
                envelope=wrapped, token=token, recipient=recipient, now=2,
            )
        except ManifestDenied:
            self.counts.denied += 1
            raise
        finally:
            self.counts.token_operations += token.operations - before
        self.counts.releases += 1
        return result
