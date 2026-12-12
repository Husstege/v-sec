import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

from harness.vsecbench import fixtures, hybrid_wrap  # noqa: E402
from harness.vsecbench.adapters.vsec_core import SnapshotMissing, VsecCoreAdapter  # noqa: E402
from harness.vsecbench.baselines.b0_plaintext import B0Plaintext  # noqa: E402
from harness.vsecbench.baselines.b1_vault import B1Vault  # noqa: E402
from harness.vsecbench.baselines.b2_segmented import B2Segmented  # noqa: E402
from harness.vsecbench.meter import Meter  # noqa: E402
from harness.vsecbench.token_sim import (  # noqa: E402
    KeyType, NotSupportedError, PinPolicy, PinRequiredError, SimToken, TouchPolicy, TouchRequiredError)
import vsec_snapshot  # noqa: E402


class TokenSimulatorTests(unittest.TestCase):
    def test_firmware_gate(self):
        with self.assertRaises(NotSupportedError):
            SimToken("old", firmware=(5, 7, 4)).generate_key(0x82, KeyType.MLKEM768)

    def test_pin_and_touch_policies(self):
        touches = iter([False, True])
        t = SimToken("t", touch=lambda: next(touches))
        pub = t.generate_key(0x82, KeyType.MLKEM768, PinPolicy.ALWAYS, TouchPolicy.ALWAYS)
        from cryptography.hazmat.primitives.asymmetric import mlkem
        ss, ct = mlkem.MLKEM768PublicKey.from_public_bytes(pub).encapsulate()
        with self.assertRaises(PinRequiredError):
            t.decapsulate(0x82, ct)
        t.verify_pin("123456")
        with self.assertRaises(TouchRequiredError):
            t.decapsulate(0x82, ct)
        t.verify_pin("123456")
        self.assertEqual(t.decapsulate(0x82, ct), ss)
        with self.assertRaises(PinRequiredError):  # PIN ALWAYS: consumed by the operation
            t.decapsulate(0x82, ct)

    def test_ciphertext_length_checked(self):
        t = SimToken("t")
        t.verify_pin("123456")
        t.generate_key(0x82, KeyType.MLKEM768)
        with self.assertRaises(ValueError):
            t.decapsulate(0x82, b"short")

    def test_no_private_key_export_and_import_disabled(self):
        t = SimToken("t")
        t.generate_key(0x82, KeyType.MLKEM768)
        meta = t.slot_metadata(0x82)
        self.assertTrue(meta["generated"])
        self.assertNotIn("private", meta)
        from cryptography.hazmat.primitives.asymmetric import mlkem
        with self.assertRaises(NotSupportedError):
            t.put_key(0x82, mlkem.MLKEM768PrivateKey.generate())


class HybridWrapTests(unittest.TestCase):
    def setUp(self):
        self.t = SimToken("A")
        self.t.verify_pin("123456")
        self.pub = hybrid_wrap.provision(self.t)

    def test_roundtrip_uses_two_token_operations(self):
        secret = os.urandom(32)
        blob = hybrid_wrap.wrap(secret, self.pub, b"ctx")
        self.assertEqual(hybrid_wrap.unwrap(blob, self.t, self.pub, b"ctx"), secret)
        self.assertEqual(self.t.operations, 2)

    def test_context_binding(self):
        blob = hybrid_wrap.wrap(os.urandom(32), self.pub, b"ctx-1")
        with self.assertRaises(Exception):
            hybrid_wrap.unwrap(blob, self.t, self.pub, b"ctx-2")

    def test_other_token_cannot_unwrap(self):
        other = SimToken("B")
        other.verify_pin("123456")
        other_pub = hybrid_wrap.provision(other)
        blob = hybrid_wrap.wrap(os.urandom(32), self.pub, b"ctx")
        with self.assertRaises(Exception):
            hybrid_wrap.unwrap(blob, other, other_pub, b"ctx")


class BaselineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ds = fixtures.generate(7, 2000)
        cls.queries = fixtures.workload(cls.ds, 7, 20, 5)
        ref = B0Plaintext()
        ref.prepare(cls.ds, Meter())
        cls.expected = [ref.query(q, Meter()) for q in cls.queries]

    def _run(self, system):
        system.prepare(self.ds, Meter())
        meters = []
        for q, exp in zip(self.queries, self.expected):
            m = Meter()
            self.assertEqual(system.query(q, m), exp, q)
            self.assertEqual(m.resident_plaintext_bytes, 0, "plaintext not released")
            meters.append((q, m))
        return meters

    def test_b1_decrypts_full_source_every_query(self):
        for q, m in self._run(B1Vault()):
            self.assertEqual(m.full_source_decryptions, 1)
            self.assertEqual(m.token_operations, 2)  # ML-KEM + X25519 per DEK unwrap
            self.assertEqual(m.plaintext_bytes_produced, len(self.ds.source))

    def test_b2_point_query_decrypts_one_segment(self):
        for q, m in self._run(B2Segmented(segment_size=4096)):
            if q["kind"] == "point":
                self.assertEqual(len(m.plaintext_ranges), 1)
                self.assertLessEqual(m.plaintext_bytes_produced, 4096 + 200)
            elif q["kind"] == "miss":
                self.assertEqual(m.plaintext_bytes_produced, 0)
            else:  # aggregate without projection scans everything
                self.assertEqual(m.unique_plaintext_bytes(), len(self.ds.source))

    def test_vsec_adapter_refuses_without_snapshot(self):
        with self.assertRaises(SnapshotMissing):
            VsecCoreAdapter().prepare(self.ds, Meter())


class SnapshotToolTests(unittest.TestCase):
    def test_inventory_snapshot_readonly_and_exclusion(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            src = tmp / "src"
            (src / "core").mkdir(parents=True)
            (src / "canon").mkdir()
            (src / "private").mkdir()
            (src / "core" / "engine.py").write_text("print('x')\n")
            (src / "canon" / "CANON_v1.md").write_text("canon\n")
            (src / "private" / "secret.txt").write_text("must not be listed\n")
            before = {p: p.stat().st_mtime_ns for p in src.rglob("*") if p.is_file()}
            inv = vsec_snapshot.inventory([str(src)], [str(src / "private")], str(tmp / "inv.json"))
            rels = {f["rel"]: f["category"] for f in inv["files"]}
            self.assertEqual(rels, {"core/engine.py": "source", "canon/CANON_v1.md": "canon"})
            meta = vsec_snapshot.snapshot(str(tmp / "inv.json"), str(tmp / "snap"))
            self.assertEqual(meta["hash_mismatches"], [])
            copied = tmp / "snap" / "root0" / "core" / "engine.py"
            self.assertFalse(os.stat(copied).st_mode & stat.S_IWUSR)
            self.assertEqual(before, {p: p.stat().st_mtime_ns for p in src.rglob("*") if p.is_file()})
            with self.assertRaises(SystemExit):
                vsec_snapshot.snapshot(str(tmp / "inv.json"), str(tmp / "snap"))
            for p in (tmp / "snap").rglob("*"):
                if p.is_file():
                    os.chmod(p, stat.S_IWUSR | stat.S_IREAD)


if __name__ == "__main__":
    unittest.main()
