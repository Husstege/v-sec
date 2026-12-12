import importlib.util
import os
import tempfile
import unittest

HAS_RUNTIME = all(importlib.util.find_spec(name) is not None for name in ("cryptography", "wasmtime"))

if HAS_RUNTIME:
    from experiments.three_path.fixture import RECORD_SIZE, generate, query_manifest
    from experiments.three_path.instrumentation import BufferTracker
    from experiments.three_path.paths import CHUNK_RECORDS
    from experiments.three_path.wasm_activation import (
        IMPORTING_MODULE, MODULE_SOURCE, WasmActivation, compile_module, run_module_checks, usage_tier, watch_writes,
    )


@unittest.skipUnless(HAS_RUNTIME, "the module checks require cryptography and wasmtime")
class WasmActivationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = generate(count=512)
        cls.hit = next(q for q in query_manifest(cls.fixture) if q.case == "authorized_hit")
        cls.record = next(r for r in cls.fixture.records if r[:16] == cls.hit.key)

    def test_module_matches_reference_on_the_shared_manifest(self):
        report = run_module_checks(self.fixture)
        self.assertTrue(report["agreement_with_expected"], report["mismatches"])
        self.assertEqual(report["max_records_in_module_memory"], 1)
        self.assertEqual(report["returned_markers"], 0)
        self.assertEqual(report["residual_markers_after_activation"], 0)
        self.assertEqual(report["python_file_writes"], 0)

    def test_one_activation_decrypts_the_module_and_one_chunk(self):
        result = WasmActivation(self.fixture).query(self.hit)
        self.assertEqual(result.status, "ok")
        self.assertEqual(int.from_bytes(result.response, "little", signed=True), usage_tier(self.record))
        self.assertEqual(result.details["data_ciphertext_bytes"], CHUNK_RECORDS * RECORD_SIZE)
        self.assertEqual(result.details["custodian_releases"], 2)
        self.assertEqual(result.counters.peak_readable_markers, CHUNK_RECORDS)

    def test_refusals_happen_before_any_data_chunk_is_decrypted(self):
        original = compile_module()
        other = compile_module(MODULE_SOURCE.read_text().replace("(i32.const 1000)", "(i32.const 1)"))
        tampered = WasmActivation(self.fixture)
        tampered.path.store.flip_byte("S/module", 0)
        cases = {
            "module_integrity_error": tampered,
            "module_measurement_mismatch": WasmActivation(self.fixture, other, contract_module=original),
            "module_has_imports": WasmActivation(self.fixture, compile_module(IMPORTING_MODULE)),
        }
        for status, activation in cases.items():
            with self.subTest(status=status):
                result = activation.query(self.hit)
                self.assertEqual(result.status, status)
                self.assertEqual(result.details["data_ciphertext_bytes"], 0)
                self.assertEqual(result.response, b"")

    def test_positive_controls_detect_writes_and_unzeroed_module_memory(self):
        directory = tempfile.mkdtemp()
        target = os.path.join(directory, "probe")
        self.assertEqual(watch_writes(lambda: open(target, "w").close()), 1)
        os.remove(target)
        os.rmdir(directory)
        result = WasmActivation(self.fixture).query(self.hit, BufferTracker(zeroize=False))
        self.assertEqual(result.details["module_memory_residual_markers"], 1)


if __name__ == "__main__":
    unittest.main()
