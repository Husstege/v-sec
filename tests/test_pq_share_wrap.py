from dataclasses import replace
import os
import unittest

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from harness.vsecbench.hybrid_wrap import provision, wrap
from harness.vsecbench.pq_share_wrap import ObjectKind, Role, ShareBinding, WRAP_SIZE, unwrap_share, wrap_share
from harness.vsecbench.token_sim import SimToken


def _token(serial):
    token = SimToken(serial)
    public = provision(token)
    token.verify_pin("123456")
    return token, public


class ShareWrapTests(unittest.TestCase):
    def setUp(self):
        self.token, self.public = _token("test-a")
        self.binding = ShareBinding("fixture", 7, 42, ObjectKind.PROJECTION,
                                    "region-south", "v1", "aggregate", "dual", Role.A)
        self.share = os.urandom(32)
        self.envelope = wrap_share(self.share, self.public, self.binding)

    def test_round_trip(self):
        self.assertEqual(len(self.envelope), WRAP_SIZE)
        self.assertEqual(WRAP_SIZE, 1222)
        self.assertEqual(unwrap_share(self.envelope, self.token, self.public, self.binding), self.share)
        self.assertEqual(self.token.operations, 2)

    def test_binding_validates_exact_integer_type_before_token_use(self):
        for field in ("version", "object_id"):
            for value in (True, 3.0, 3.5, -1, 2**64, "3"):
                with self.subTest(field=field, value=value):
                    binding = replace(self.binding, **{field: value})
                    with self.assertRaises(ValueError):
                        wrap_share(self.share, self.public, binding)
                    with self.assertRaises(ValueError):
                        unwrap_share(self.envelope, self.token, self.public, binding)
        self.assertEqual(self.token.operations, 0)

    def test_swapped_context_never_releases_the_share(self):
        changes = dict(dataset="other", version=8, object_id=43, kind=ObjectKind.FRAGMENT,
                       context="region-north", dialect="v2", policy_class="raw", profile="single")
        for field, value in changes.items():
            with self.subTest(field=field), self.assertRaises(InvalidTag):
                unwrap_share(self.envelope, self.token, self.public, replace(self.binding, **{field: value}))

    def test_wrong_role_or_recipient_refused_before_token_use(self):
        other_token, other_public = _token("test-b")
        with self.assertRaises(ValueError):
            unwrap_share(self.envelope, self.token, self.public, replace(self.binding, role=Role.B))
        with self.assertRaises(ValueError):
            unwrap_share(self.envelope, self.token, other_public, self.binding)
        with self.assertRaises(ValueError):
            unwrap_share(self.envelope, other_token, other_public, self.binding)
        same_serial, other_keys = _token(self.token.serial)
        with self.assertRaises(ValueError):
            unwrap_share(self.envelope, same_serial, other_keys, self.binding)
        self.assertEqual(self.token.operations + other_token.operations + same_serial.operations, 0)

    def test_format_and_suite_checked_before_token_use(self):
        for offset in range(10):  # magic, version, suite IDs, role and both slots
            with self.subTest(offset=offset):
                changed = bytearray(self.envelope)
                changed[offset] ^= 1
                with self.assertRaises(ValueError):
                    unwrap_share(bytes(changed), self.token, self.public, self.binding)
        for malformed in (b"", self.envelope[:-1], self.envelope + b"\x00", wrap(self.share, self.public, b"old")):
            with self.assertRaises(ValueError):
                unwrap_share(malformed, self.token, self.public, self.binding)
        self.assertEqual(self.token.operations, 0)

    def test_changed_protected_bytes_refused(self):
        for offset in (42, 42 + 1088, 42 + 1120, len(self.envelope) - 1):
            with self.subTest(offset=offset):
                changed = bytearray(self.envelope)
                changed[offset] ^= 1
                with self.assertRaises(InvalidTag):
                    unwrap_share(bytes(changed), self.token, self.public, self.binding)

    def test_rewrap_preserves_ciphertext_and_two_share_requirement(self):
        token_b, public_b = _token("test-b")
        binding_b = replace(self.binding, role=Role.B)
        share_b = os.urandom(32)
        key = bytes(a ^ b for a, b in zip(self.share, share_b, strict=True))
        nonce = os.urandom(12)
        ad = b"fixture data"
        plaintext = b"one synthetic projection"
        ciphertext = AESGCM(key).encrypt(nonce, plaintext, ad)

        old_a = unwrap_share(self.envelope, self.token, self.public, self.binding)
        new_token, new_public = _token("test-a-spare")
        new_envelope = wrap_share(old_a, new_public, self.binding)
        new_a = unwrap_share(new_envelope, new_token, new_public, self.binding)
        envelope_b = wrap_share(share_b, public_b, binding_b)
        new_b = unwrap_share(envelope_b, token_b, public_b, binding_b)
        with self.assertRaises(InvalidTag):
            AESGCM(new_a).decrypt(nonce, ciphertext, ad)
        reconstructed = bytes(a ^ b for a, b in zip(new_a, new_b, strict=True))
        self.assertEqual(AESGCM(reconstructed).decrypt(nonce, ciphertext, ad), plaintext)


if __name__ == "__main__":
    unittest.main()
