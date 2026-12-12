"""The manifest relay checks exactly the ciphertext the native reader holds (single read)."""

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

RELAY = Path(__file__).resolve().parents[1] / "experiments" / "pq_acceptance" / "native_relay.py"


def relay_session(requests):
    with tempfile.TemporaryDirectory() as tmp:
        blocks = [os.urandom(176) for _ in range(4)]
        path = Path(tmp) / "c.bin"
        path.write_bytes(b"H" * 64 + b"".join(blocks))
        setup = {"file": str(path), "dataset": "t", "version": 1, "block_start": 64, "block_bytes": 176,
                 "keys": [{"slot": s, "key_hex": os.urandom(32).hex()} for s in range(4)]}
        lines = [json.dumps(setup)] + [json.dumps(r(blocks)) for r in requests]
        p = subprocess.run([sys.executable, "-B", str(RELAY)], input="\n".join(lines) + "\n",
                           capture_output=True, text=True, timeout=120)
        return [json.loads(l) for l in p.stdout.splitlines()], p.returncode


def test_single_read_releases_for_the_reader_bytes_without_reading_the_file():
    out, rc = relay_session([lambda b: {"operation": "release", "slot": 2, "blob_hex": b[2].hex()},
                             lambda b: {"operation": "meter"}])
    assert rc == 0 and out[0] == {"ready": True} and len(bytes.fromhex(out[1]["key_hex"])) == 32
    assert out[2]["manifest_ciphertext_read_bytes"] == 0 and out[2]["manifest_ciphertext_received_bytes"] == 176


def test_single_read_refuses_bytes_that_differ_from_the_manifest():
    for bad in (lambda b: b[1].hex(), lambda b: (b[2][:-1] + bytes([b[2][-1] ^ 1])).hex()):
        out, rc = relay_session([lambda b, bad=bad: {"operation": "release", "slot": 2, "blob_hex": bad(b)}])
        assert rc != 0 and len(out) == 1                      # no key line: the relay refused


def test_double_read_mode_is_unchanged():
    out, rc = relay_session([lambda b: {"operation": "release", "slot": 0}, lambda b: {"operation": "meter"}])
    assert rc == 0 and out[2]["manifest_ciphertext_read_bytes"] == 176
    assert out[2]["manifest_ciphertext_received_bytes"] == 0
