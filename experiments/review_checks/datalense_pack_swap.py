# Run: python -B -m experiments.review_checks.datalense_pack_swap   (needs the .NET 8 SDK)
"""A6: swap two sealed packs of the same field type and read through the unchanged reader."""
import json, secrets, shutil, tempfile
from pathlib import Path
from experiments.datalense_copy import manifest_length as ml, sealed_manifest as sm
sm.WRITERS["PADDED"] = ml.WRITERS["PADDED"]
truth = sm.cells()
with tempfile.TemporaryDirectory() as t:
    work = Path(t); store = work / "store"; store.mkdir(); mapfile = work / "map.json"
    ctx = secrets.token_hex(28).upper()
    (work / "cells.json").write_text(json.dumps(truth))
    dll = sm.build_probe("PADDED", work)
    sm.probe(dll, "build", store, work / "cells.json", ctx, mapfile)
    route = json.loads(mapfile.read_text())
    a, b = route["427/status"], route["428/status"]
    va = next(x["value"] for x in truth if x["invoice"] == 427 and x["field"] == "status")
    vb = next(x["value"] for x in truth if x["invoice"] == 428 and x["field"] == "status")
    tmp = work / "tmp"; shutil.move(store / a, tmp); shutil.move(store / b, store / a); shutil.move(tmp, store / b)
    reads = {r["key"]: r for r in json.loads(sm.probe(dll, "read", store, mapfile, env={"VSEC_DATALENSE_HARDWARE_CONTEXT_HEX": ctx}))}
    print(json.dumps({"427_status_true": va, "428_status_true": vb,
                      "read_427_after_swap": reads["427/status"], "read_428_after_swap": reads["428/status"]}, indent=1))
