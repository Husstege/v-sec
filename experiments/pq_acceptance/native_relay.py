"""Local pipe between the native benchmark and the Python manifest verifier."""

from dataclasses import asdict
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from experiments.pq_acceptance.shares import Counts, FixtureShares
from harness.vsecbench.pq_share_wrap import ObjectKind, Role


def emit(value):
    print(json.dumps(value), flush=True)


def main():
    setup = json.loads(sys.stdin.readline())
    base, width = setup["block_start"], setup["block_bytes"]
    keys = {key["slot"]: bytes.fromhex(key["key_hex"]) for key in setup["keys"]}
    counts = Counts()
    runtime_bytes = received_bytes = 0
    with Path(setup["file"]).open("rb") as file:
        def read(slot):
            file.seek(base + slot * width)
            blob = file.read(width)
            if len(blob) != width:
                raise ValueError("Incomplete native block")
            return blob

        blobs = {slot: read(slot) for slot in keys}
        shares = FixtureShares(setup["dataset"], setup["version"], blobs, {Role.A: keys.__getitem__},
                               counts, kind=ObjectKind.PROJECTION)
        keys.clear()
        emit({"ready": True})
        for line in sys.stdin:
            request = json.loads(line)
            if request["operation"] == "release":
                slot = request["slot"]
                if "blob_hex" in request:              # single read: the bytes the native reader will decrypt
                    blob = bytes.fromhex(request["blob_hex"])
                    received_bytes += len(blob)
                else:
                    blob = read(slot)
                    runtime_bytes += len(blob)
                emit({"key_hex": shares.release(Role.A, slot, blob).hex()})
            elif request["operation"] == "meter":
                emit({**asdict(counts), "manifest_ingest_bytes": len(blobs) * width,
                      "manifest_ciphertext_read_bytes": runtime_bytes,
                      "manifest_ciphertext_received_bytes": received_bytes})
            else:
                raise ValueError("Unknown relay operation")


if __name__ == "__main__":
    main()
