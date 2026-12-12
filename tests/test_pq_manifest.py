from dataclasses import replace
from hashlib import sha256
import unittest

from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

from harness.vsecbench.hybrid_wrap import provision
from harness.vsecbench.pq_manifest import Entry, Latest, ManifestDenied, ManifestRelease, ManifestTree, SignedManifest
from harness.vsecbench.pq_share_wrap import ObjectKind, Role, ShareBinding, wrap_share
from harness.vsecbench.token_sim import SimToken


class ManifestTests(unittest.TestCase):
    def setUp(self):
        self.signer = MLDSA65PrivateKey.generate()
        self.token = SimToken("role-a")
        self.recipient = provision(self.token)
        self.token.verify_pin("123456")
        self.verifier = ManifestRelease("fixture", self.signer.public_key())
        self.binding = ShareBinding("fixture", 4, 17, ObjectKind.PROJECTION, "scope", "v1",
                                    "aggregate", "dual", Role.A)
        self.share = b"x" * 32
        self.ciphertext = b"sealed fixture projection"
        self.envelope = wrap_share(self.share, self.recipient, self.binding)
        self.entry = Entry.from_storage(self.binding, self.recipient, self.ciphertext, self.envelope)
        self.tree = ManifestTree("fixture", 4, [self.entry])
        self.manifest = self.tree.sign(self.signer)
        self.latest = Latest.issue(self.manifest, 10, 20, self.signer)

    def release(self, **overrides):
        args = dict(manifest=self.manifest, latest=self.latest, entry=self.entry,
                    proof=self.tree.proof(self.entry), binding=self.binding, ciphertext=self.ciphertext,
                    envelope=self.envelope, token=self.token, recipient=self.recipient, now=11)
        return self.verifier.release(**(args | overrides))

    def test_signed_current_manifest_can_release_its_bound_share(self):
        self.assertEqual(self.release(), self.share)
        self.assertEqual(self.token.operations, 2)

    def test_both_signatures_are_checked(self):
        for field in ("manifest", "latest"):
            signed = getattr(self, field)
            invalid = replace(signed, signature=bytes([signed.signature[0] ^ 1]) + signed.signature[1:])
            with self.subTest(field=field), self.assertRaises(ManifestDenied):
                self.release(**{field: invalid})
        self.assertEqual(self.token.operations, 0)

    def test_wire_round_trip_requires_exact_framing(self):
        manifest, latest = self.manifest.encoded(), self.latest.encoded()
        self.assertEqual(self.release(manifest=SignedManifest.from_bytes(manifest),
                                      latest=Latest.from_bytes(latest)), self.share)
        for parser, wire, wrong in ((SignedManifest.from_bytes, manifest, latest),
                                    (Latest.from_bytes, latest, manifest)):
            for malformed in (wire[:-1], wire + b"\x00", wrong):
                with self.assertRaises(ManifestDenied):
                    parser(malformed)

    def test_latest_must_be_current_match_this_manifest_and_be_well_typed(self):
        for now in (9, 20, True, 11.0):
            with self.subTest(now=now), self.assertRaises(ManifestDenied):
                self.release(now=now)
        for latest in (replace(self.latest, manifest_hash=b"?" * 32), replace(self.latest, issued_at="10")):
            with self.assertRaises(ManifestDenied):
                self.release(latest=latest)
        self.assertEqual(self.token.operations, 0)

    def test_pin_refuses_an_older_still_valid_snapshot(self):
        updated = replace(self.binding, version=5)
        wrapped = wrap_share(self.share, self.recipient, updated)
        entry = Entry.from_storage(updated, self.recipient, self.ciphertext, wrapped)
        tree = ManifestTree("fixture", 5, [entry])
        manifest = tree.sign(self.signer)
        latest = Latest.issue(manifest, 10, 20, self.signer)
        self.assertEqual(self.release(manifest=manifest, latest=latest, entry=entry, proof=tree.proof(entry),
                                      binding=updated, envelope=wrapped), self.share)
        with self.assertRaisesRegex(ManifestDenied, "rollback"):
            self.release()
        self.assertEqual(self.token.operations, 2)

    def test_same_version_cannot_change_root_after_pin(self):
        self.release()
        changed = replace(self.entry, ciphertext_hash=sha256(b"replacement").digest())
        other = ManifestTree("fixture", 4, [changed]).sign(self.signer)
        with self.assertRaisesRegex(ManifestDenied, "Conflicting"):
            self.release(manifest=other, latest=Latest.issue(other, 10, 20, self.signer))
        self.assertEqual(self.token.operations, 2)

    def test_changed_inputs_stop_before_token_use(self):
        other = SimToken("other")
        other_public = provision(other)
        swaps = (
            {"ciphertext": b"wrong bytes"}, {"envelope": b"wrong envelope"},
            {"recipient": other_public, "token": other},
            {"binding": replace(self.binding, object_id=18)},
            {"binding": replace(self.binding, role=Role.B)},
            {"proof": replace(self.tree.proof(self.entry), siblings=(b"?" * 32,))},
            {"entry": replace(self.entry, ciphertext_hash=b"?" * 32)},
        )
        for values in swaps:
            with self.subTest(fields=tuple(values)), self.assertRaises(ManifestDenied):
                self.release(**values)
        self.assertEqual(self.token.operations + other.operations, 0)

    def test_tree_shape_for_odd_sizes_and_every_proof(self):
        def reference(entries):
            if len(entries) == 1:
                return sha256(b"\x00" + entries[0].encoded()).digest()
            split = 1 << ((len(entries) - 1).bit_length() - 1)
            return sha256(b"\x01" + reference(entries[:split]) + reference(entries[split:])).digest()

        entries = [replace(self.entry, binding=replace(self.binding, object_id=n)) for n in range(10)]
        for size in range(1, len(entries) + 1):
            tree = ManifestTree("fixture", 4, entries[:size])
            self.assertEqual(tree.header.root, reference(entries[:size]))
            for entry in entries[:size]:
                proof = tree.proof(entry)
                proof.verify(entry, size, tree.header.root)
                with self.assertRaises(ManifestDenied):
                    replace(proof, index=size).verify(entry, size, tree.header.root)
        with self.assertRaisesRegex(ManifestDenied, "Duplicate"):
            ManifestTree("fixture", 4, [self.entry, self.entry])


if __name__ == "__main__":
    unittest.main()
