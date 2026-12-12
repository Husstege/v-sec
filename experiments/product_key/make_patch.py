"""Writes vsec-core-fixes/product-key/product-key.patch: every patched file against its base, as paths in the real tree
(E:\\vsec5). The base is the unchanged snapshot, except VsecIndexPackReader.cs, whose base is the pack-binding fix of
E42 (vsec-core-fixes/datalense-pack-binding/), so the patch builds on the repairs of E39 to E42.

  python -m experiments.product_key.make_patch          writes the patch
  python -m experiments.product_key.make_patch --check  exits 1 if the patch on disk differs
"""

import difflib
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
SNAP = ROOT / "vsec-core-snapshot"
FIX = ROOT / "vsec-core-fixes" / "product-key"
SRC = FIX / "src"
PATCH = FIX / "product-key.patch"

# real path -> base file (None: a new file)
FILES = {
    "Mother_ui3_v3_H1D/src/Vsec.Bootstrapper/Program.cs": SNAP / "Mother_ui3_v3_H1D/src/Vsec.Bootstrapper/Program.cs",
    "Mother_ui3_v3_H1D/src/Vsec.Bootstrapper/RuntimeBlobReader.cs": SNAP / "Mother_ui3_v3_H1D/src/Vsec.Bootstrapper/RuntimeBlobReader.cs",
    "Mother_ui3_v3_H1D/src/Vsec.Bootstrapper/Vsec.Bootstrapper.csproj": SNAP / "Mother_ui3_v3_H1D/src/Vsec.Bootstrapper/Vsec.Bootstrapper.csproj",
    "Mother_ui3_v3_H1D/src/Vsec.Bootstrapper/DataLenseLauncher.cs": None,
    "Mother_ui3_v3_H1D/src/Vsec.Bootstrapper/HardwareContextDetector.cs": SNAP / "Mother_ui3_v3_H1D/src/Vsec.Bootstrapper/HardwareContextDetector.cs",
    "Mother_ui3_v3_H1D/src/Mother.Core/Services/ProvisionEngine.cs": SNAP / "Mother_ui3_v3_H1D/src/Mother.Core/Services/ProvisionEngine.cs",
    "Mother_ui3_v3_H1D/src/Mother.Core/Mother.Core.csproj": SNAP / "Mother_ui3_v3_H1D/src/Mother.Core/Mother.Core.csproj",
    "Mother_ui3_v3_H1D/tools_src/Vsec.MediaChunkPack/Program.cs": SNAP / "Mother_ui3_v3_H1D/tools_src/Vsec.MediaChunkPack/Program.cs",
    "Mother_ui3_v3_H1D/src/Vsec.ProductKey/VsecWebAuthn.cs": None,
    "Mother_ui3_v3_H1D/src/Vsec.ProductKey/VsecKeyFile.cs": None,
    "Mother_ui3_v3_H1D/src/Vsec.ProductKey/ContextHandoff.cs": None,
    "Mother_ui3_v3_H1D/src/Vsec.ProductKey/ProductKeyOpener.cs": None,
    "Mother_ui3_v3_H1D/src/Vsec.ProductKey/ProductKeyEnrollment.cs": None,
    "VSEC_APPS/VSEC-DATALENCE/DataLenseLabPacks.cs": SNAP / "VSEC-DATALENCE/DataLenseLabPacks.cs",
    "VSEC_APPS/VSEC-DATALENCE/DataLenseStorageContext.cs": None,
    "VSEC_APPS/VSEC-DATALENCE/VsecIndexPackReader.cs": ROOT / "vsec-core-fixes/datalense-pack-binding/VsecIndexPackReader.cs",
    "VSEC_APPS/VSEC-DATALENCE-SandboxHost/App.xaml.cs": SNAP / "VSEC_APPS/VSEC-DATALENCE-SandboxHost/App.xaml.cs",
    "VSEC_APPS/VSEC-DATALENCE-SandboxHost/Vsec.Apps.DataLense.SandboxHost.csproj": SNAP / "VSEC_APPS/VSEC-DATALENCE-SandboxHost/Vsec.Apps.DataLense.SandboxHost.csproj",
}
REMOVED = {"Mother_ui3_v3_H1D/src/Vsec.Bootstrapper/HardwareContextDetector.cs"}


def lines(path):
    return path.read_text().splitlines(keepends=True) if path and path.exists() else []


def build() -> str:
    out = []
    for real, base in FILES.items():
        new = [] if real in REMOVED else lines(SRC / real)
        old = lines(base)
        diff = difflib.unified_diff(old, new, "/dev/null" if base is None else "a/" + real,
                                    "/dev/null" if real in REMOVED else "b/" + real, n=3)
        for line in diff:   # a last line without newline gets the marker that patch(1) expects
            out.append(line if line.endswith("\n") else line + "\n\\ No newline at end of file\n")
    return "".join(out)


if __name__ == "__main__":
    text = build()
    if "--check" in sys.argv:
        sys.exit(0 if PATCH.exists() and PATCH.read_text() == text else 1)
    PATCH.write_text(text)
    print(PATCH, len(text.splitlines()), "lines")
