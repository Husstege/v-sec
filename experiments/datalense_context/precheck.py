"""Logic test of part B before the hardware run, with software keys and the real DataLense writer and reader of E42.

  python -B -m experiments.datalense_context.precheck

Not a registered measurement; the hardware run on the user's PC is (docs/DATALENSE_CONTEXT_PROTOCOL.md, part B).
"""

import json
import secrets
import shutil
import sys
import tempfile
from pathlib import Path

from experiments.datalense_context import observer, wrap
from experiments.datalense_context.software import SoftwarePrfKey

ROOT = Path(__file__).resolve().parents[2]
FIX = ROOT / "vsec-core-fixes/datalense-pack-binding"


def main():
    from experiments.datalense_copy import sealed_manifest as sm
    sm.READER, sm.WRITERS["BOUND"] = FIX / "VsecIndexPackReader.cs", FIX / "VsecIndexPackWriter.cs"
    out = {}
    with tempfile.TemporaryDirectory(prefix="ctxpre-") as t:
        work = Path(t)
        carrier, operator = work / "carrier", work / "operator"
        store = carrier / "DataLens" / "runtime" / "lab"
        (carrier / "start").mkdir(parents=True)
        store.mkdir(parents=True)
        operator.mkdir()
        a, b, c = SoftwarePrfKey(), SoftwarePrfKey(), SoftwarePrfKey()
        ctx = secrets.token_bytes(28)
        doc = wrap.provision(ctx, [("A", a.credential_id, a.prf), ("B", b.credential_id, b.prf)])
        (carrier / "start" / "vsec-context.json").write_text(wrap.dumps(doc))
        truth = sm.cells()
        (operator / "cells.json").write_text(json.dumps(truth))
        dll = sm.build_probe("BOUND", operator)
        sm.probe(dll, "build", store, operator / "cells.json", ctx.hex().upper(), operator / "map.json")
        route = json.loads((operator / "map.json").read_text())

        def read(context):
            if context is None:
                return 0
            got = json.loads(sm.probe(dll, "read", store, operator / "map.json",
                                      env={"VSEC_DATALENSE_HARDWARE_CONTEXT_HEX": context.hex().upper()}))
            want = {f"{x['invoice']}/{x['field']}": x["value"] for x in truth}
            return sum(r["ok"] and r["value"] == want[r["key"]] for r in got)

        files = [p for p in carrier.rglob("*") if p.is_file()]
        out["B1_context_found_on_carrier"] = any(ctx in p.read_bytes() or ctx.hex().encode() in p.read_bytes().lower()
                                                 for p in files)
        out["B1_packs_written"] = len(route)
        out["B2_read_with_key_A"] = read(wrap.open_context(doc, a.credential_id, a.prf))
        out["B3_read_with_key_B"] = read(wrap.open_context(doc, b.credential_id, b.prf))
        copy = work / "copy"
        shutil.copytree(carrier, copy)
        found = observer.candidates(copy)
        out["B4_candidates_found_in_copy"] = sum(len(v) for v in found.values())
        out["B4_read_with_candidates"] = max([read(bytes.fromhex(h)) for h in found] or [0])
        out["B5_unregistered_key_opens"] = wrap.open_context(doc, c.credential_id, c.prf) is not None
        swapped = json.loads(json.dumps(doc))
        swapped["keys"][1]["wrapped"], swapped["keys"][1]["nonce"] = doc["keys"][0]["wrapped"], doc["keys"][0]["nonce"]
        out["B6_swapped_entry_opens"] = wrap.open_context(swapped, b.credential_id, b.prf) is not None
        out["B7_without_user_verification_opens"] = wrap.open_context(
            doc, a.credential_id, lambda s: a.prf(s, user_verified=False)) is not None
    print(json.dumps(out, indent=1))
    return out


if __name__ == "__main__":
    sys.exit(0 if main() else 1)
