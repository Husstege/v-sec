"""Adapter for the original VSEC Core (B3).

The original implementation is the scientific reference and is not
re-implemented here. VSEC Core is the DataLense VSEC v1.2 code
(namespace ``Vsec.Apps.DataLense``). The existing native bridge in
``experiments/three_path/native_compare.py`` already compiles a temporary,
instrumented copy of the reviewed ``VsecIndexPackReader.cs`` and leaves the
original files unchanged. B3 builds on that bridge instead of a second one.

This adapter only checks the preconditions and refuses to run when they are
not met, so that no result can be attributed to VSEC by accident:
- the supplied source file must match the reviewed SHA-256 recorded in
  ``native_compare.SOURCE_SHA256``;
- the .NET 8 SDK (``dotnet``) must be available.

Running B3 itself uses the native_compare runner and its fixture
(path ``C_native_activation_only``), not the synthetic fixture of this harness.
"""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path

from ..baselines.common import SystemUnderTest


class SnapshotMissing(RuntimeError):
    pass


def reviewed_source_sha256() -> str:
    from experiments.three_path.native_compare import SOURCE_SHA256
    return SOURCE_SHA256


def check_preconditions(vsec_source: Path | None) -> Path:
    if vsec_source is None or not Path(vsec_source).is_file():
        raise SnapshotMissing("VsecIndexPackReader.cs not supplied; see vsec-core-snapshot/README.md")
    digest = hashlib.sha256(Path(vsec_source).read_bytes()).hexdigest()
    expected = reviewed_source_sha256()
    if digest != expected:
        raise SnapshotMissing(f"source SHA-256 {digest} differs from the reviewed revision {expected}")
    if shutil.which("dotnet") is None:
        raise SnapshotMissing(".NET 8 SDK (dotnet) not available in this environment")
    return Path(vsec_source)


class VsecCoreAdapter(SystemUnderTest):
    code = "B3"
    description = "Original VSEC Core (DataLense v1.2) via experiments/three_path native bridge"

    def __init__(self, vsec_source=None):
        self.vsec_source = vsec_source

    def prepare(self, dataset, meter):
        check_preconditions(self.vsec_source)
        raise SnapshotMissing(
            "B3 runs through experiments.three_path.native_compare with its own fixture: "
            "python -B -m experiments.three_path.native_compare --vsec-source <VsecIndexPackReader.cs>"
        )

    def query(self, q, meter):  # pragma: no cover - unreachable by design
        raise SnapshotMissing("use experiments.three_path.native_compare")
