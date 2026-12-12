"""One key, before the acceptance run: does the C# route of the product patch get a prf output from this key?

The first acceptance attempt (20261211T085118Z-ae4c42ba) stopped at the registration of key A: the adapter then decided
on Windows' bPrfEnabled alone. This probe registers one key and records the three signals separately (bPrfEnabled, the
"hmac-secret" output in the key's own authenticator data, a prf result at registration), then asks the key twice for a
prf output with one salt. It records lengths, flags, counters and whether both outputs are equal; never an output.
Nothing is written to a stick; the key gets one extra non-resident credential.

  python -m experiments.product_key.probe_key [--label A] [--out T:\\product-key-metingen]
"""

import argparse
import datetime as dt
import json
import platform
import shutil
import subprocess
import sys
import uuid
from pathlib import Path

from experiments.product_key import acceptance as acc


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--label", default="A")
    p.add_argument("--out", type=Path, default=acc.ROOT.parent / "product-key-metingen")
    a = p.parse_args(argv)
    if acc.git("status", "--porcelain", "--untracked-files=all") or a.out.resolve().is_relative_to(acc.ROOT.resolve()):
        print("needs a clean checkout and an output folder outside it", file=sys.stderr)
        return 1
    out = a.out / ("probe-" + dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ-") + uuid.uuid4().hex[:8])
    out.mkdir(parents=True)
    report = dict(kind="key probe", label=a.label, os=platform.platform(), git_commit=acc.git("rev-parse", "HEAD"),
                  git_dirty=False, sources={q.relative_to(acc.ROOT).as_posix(): acc.sha(q) for q in acc.TOOL_FILES + [Path(__file__)]})
    try:
        tool = acc.build(out / "build")["tool"]
        print(f"Steek alleen sleutel {a.label} in. Windows vraagt drie keer om PIN en aanraking: registratie, en twee keer het geheim.")
        r = subprocess.run(["dotnet", str(tool), "probe-key", a.label], capture_output=True, text=True, timeout=900)
        report["probe"] = json.loads(r.stdout) if r.stdout.strip() else None
        report["exit_code"] = r.returncode
        if r.stderr.strip():
            report["stderr"] = r.stderr.strip()[-1000:]
    except Exception as error:
        report["error"] = f"{type(error).__name__}: {error}"
    finally:
        shutil.rmtree(out / "build", ignore_errors=True)
        (out / "stdout.json").write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    probe = report.get("probe") or {}
    ok = probe.get("phase") == "complete" and probe["prf_1"]["output_bytes"] == 32 and probe["prf_2"]["same_output_as_first"]
    print(json.dumps(probe, indent=2, ensure_ascii=False))
    print(out, "PRF WERKT" if ok else "GEEN PRF-UITVOER")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
