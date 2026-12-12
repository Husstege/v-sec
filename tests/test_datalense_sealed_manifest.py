"""The repair in vsec-core-fixes/ is exactly the patch applied to the unchanged snapshot."""

import shutil
import subprocess
from pathlib import Path

import pytest

from experiments.datalense_copy import sealed_manifest as sm

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "vsec-core-fixes" / "datalense-sealed-manifest"
FILES = ("VsecIndexPackWriter.cs", "VsecInvoiceDetailMaterializer.cs")


@pytest.mark.skipif(shutil.which("patch") is None, reason="needs patch")
def test_patch_turns_the_snapshot_into_the_fixed_files(tmp_path):
    for name in FILES:
        shutil.copy(ROOT / "vsec-core-snapshot" / "VSEC-DATALENCE" / name, tmp_path / name)
    subprocess.run(["patch", "-p1", "-s", "-i", str(FIX / "datalense-sealed-manifest.patch")], cwd=tmp_path, check=True)
    for name in FILES:
        assert (tmp_path / name).read_bytes() == (FIX / name).read_bytes()


def test_fixed_writer_writes_no_readable_manifest():
    text = (FIX / "VsecIndexPackWriter.cs").read_text()
    assert '"vsecmedia-manifest.blob"' in text and "SerializeToUtf8Bytes" in text
    assert "File.WriteAllText" not in text


def test_padding_matches_the_writer():
    p = sm.padded(b"field,value\nstatus,SETTLED\n")
    assert len(p) == 256 * 1024 and p.startswith(b"field,value\nstatus,SETTLED\n# VSEC_DATALENSE_INDEX_PADDING\n#")


FIX2 = ROOT / "vsec-core-fixes" / "datalense-fixed-manifest-length"


@pytest.mark.skipif(shutil.which("patch") is None, reason="needs patch")
def test_length_patch_on_top_of_the_e39_writer_and_cumulative_patch_on_the_snapshot(tmp_path):
    step = tmp_path / "step"
    step.mkdir()
    shutil.copy(FIX / "VsecIndexPackWriter.cs", step / "VsecIndexPackWriter.cs")
    subprocess.run(["patch", "-p1", "-s", "-i", str(FIX2 / "fixed-manifest-length.patch")], cwd=step, check=True)
    assert (step / "VsecIndexPackWriter.cs").read_bytes() == (FIX2 / "VsecIndexPackWriter.cs").read_bytes()
    whole = tmp_path / "whole"
    whole.mkdir()
    for name in FILES:
        shutil.copy(ROOT / "vsec-core-snapshot" / "VSEC-DATALENCE" / name, whole / name)
    subprocess.run(["patch", "-p1", "-s", "-i", str(FIX2 / "datalense-cumulative.patch")], cwd=whole, check=True)
    for name in FILES:
        assert (whole / name).read_bytes() == (FIX2 / name).read_bytes()


MUT = ROOT / "vsec-core-fixes" / "datalense-mutable-store"


@pytest.mark.skipif(shutil.which("patch") is None, reason="needs patch")
def test_mutable_store_patches(tmp_path):
    snap = ROOT / "vsec-core-snapshot" / "VSEC-DATALENCE" / "VsecMutableTextStore.cs"
    for patch, start, result in (("step1-sealed.patch", snap, MUT / "step1-sealed"),
                                 ("step2-fixed-length.patch", MUT / "step1-sealed" / "VsecMutableTextStore.cs", MUT / "step2-fixed-length"),
                                 ("mutable-store-cumulative.patch", snap, MUT / "step2-fixed-length")):
        d = tmp_path / patch
        d.mkdir()
        shutil.copy(start, d / "VsecMutableTextStore.cs")
        subprocess.run(["patch", "-p1", "-s", "-i", str(MUT / patch)], cwd=d, check=True)
        assert (d / "VsecMutableTextStore.cs").read_bytes() == (result / "VsecMutableTextStore.cs").read_bytes()
