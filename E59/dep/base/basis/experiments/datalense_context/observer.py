"""The observer of parts A and B (docs/DATALENSE_CONTEXT_PROTOCOL.md): looks for a context in a copy, files only.

Returns where candidates were found (file and line), never the values in the output.
"""

import re
from pathlib import Path

HEX56 = re.compile(rb"(?<![0-9A-Fa-f])[0-9A-Fa-f]{56}(?![0-9A-Fa-f])")


def candidates(root: Path):
    found = {}
    for p in sorted(root.rglob("*")):
        if not p.is_file() or p.stat().st_size > 50_000_000:
            continue
        data = p.read_bytes()
        for m in HEX56.finditer(data):
            line = data.count(b"\n", 0, m.start()) + 1
            found.setdefault(m.group().decode().upper(), []).append(f"{p.relative_to(root).as_posix()}:{line}")
    return found
