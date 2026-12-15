"""Summarise the published V-SEC v1.1 E59 run using only the Python standard library.

This reads a fixed synthetic record. Use E59/audit59.py for cryptographic checks.
Copyright 2026 Emil Husstege. SPDX-License-Identifier: Apache-2.0
"""

import argparse
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
from zipfile import ZipFile

RUN = "20261213T110404Z-1a2a21ba"
DIGEST = "6faffd5b71b1e9d1f3c3b2668d434453518fbc91dd366c7fab751b6c27df9725"
ARCHIVE = Path(__file__).resolve().parents[1] / "results" / "runs" / RUN / f"{RUN}.zip"


def inspect(archive):
    # Check the bytes we will parse. Never extract files or run code from the ZIP.
    with archive.open("rb") as stream:
        data = stream.read(36_228 + 1)  # Reject both longer and shorter archives.
    if sha256(data).hexdigest() != DIGEST:
        raise ValueError(f"Expected the original {RUN}.zip (SHA-256 {DIGEST})")
    with ZipFile(BytesIO(data)) as evidence:
        rows = json.loads(evidence.read("measurement.json"))["rows"]

    released = denied = refused_bytes = 0
    for row in rows:
        body = row["body"]
        byte_count = sum(block["size"] for block in body["reads"])
        if body["decision"] == "ok":
            released += 1
            job = row["incoming"]["task"]["job"]
            fields = ", ".join(sorted(row["recipient"]))
            print(f"{job}: {fields} ({byte_count} encrypted bytes read)")
        else:
            denied += 1
            refused_bytes += byte_count
            if row["recipient"] or body["delivery"] is not None or body["reads"]:
                raise ValueError("A refused request records a read or a delivery")
    print(f"{len(rows)} requests | {released} released | {denied} refused")
    print(f"Recorded encrypted bytes read on refusal: {refused_bytes}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", nargs="?", type=Path, default=ARCHIVE,
                        help="Path to the published E59 hardware ZIP")
    try:
        inspect(parser.parse_args().archive)
    except (OSError, ValueError) as error:
        parser.exit(1, f"Cannot inspect E59: {error}\n")
