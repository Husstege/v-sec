"""Acceptance run T1 to T9 of the product patch (docs/PRODUCT_KEY_PATCH_PROTOCOL.md), on the Windows pc of the user.

  python -m experiments.product_key.acceptance --check --carrier X:\\ --start-dir <dir> --datalense-app <dir>
  python -m experiments.product_key.acceptance --carrier X:\\ --start-dir <dir> --datalense-app <dir> --out T:\\product-key-metingen
      [--old-fingerprint HEX56]
  python -m experiments.product_key.acceptance --soft --out <dir>        dry run here, software keys, no Windows parts

--start-dir holds the patched starter (Start.exe, built from E:\\vsec5 with vsec-core-fixes/product-key/product-key.patch);
--datalense-app the published patched DataLense app (Vsec.Apps.DataLense.SandboxHost.exe). --old-fingerprint is the
context the unpatched code computes for this stick (ProvisionEngine.ComputeHardwareContextHexForCarrier), used as a
candidate in T3 and searched for in T2; without it, those two parts record that it was not given.

Everything runs from a clean checkout; the output goes outside it, one folder per run, failed runs kept. The secrets
(K_rt, C_st, prf output) never reach Python or a file: key requests, unwrapping and the secret search happen inside the
measurement tool (experiments/product_key/tool).
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
PROTOCOL = "docs/PRODUCT_KEY_PATCH_PROTOCOL.md"
FIX = ROOT / "vsec-core-fixes" / "product-key" / "src"
PK = FIX / "Mother_ui3_v3_H1D" / "src" / "Vsec.ProductKey"
DL = FIX / "VSEC_APPS" / "VSEC-DATALENCE"
MEDIA = FIX / "Mother_ui3_v3_H1D" / "tools_src" / "Vsec.MediaChunkPack" / "Program.cs"
MEDIA_PROJ = ROOT / "vsec-core-snapshot" / "Mother_ui3_v3_H1D" / "tools_src" / "Vsec.MediaChunkPack" / "Vsec.MediaChunkPack.csproj"
TOOL_FILES = [HERE / "tool" / "Program.cs", HERE / "csharp_check" / "SoftKeys.cs", PK / "VsecWebAuthn.cs", PK / "VsecKeyFile.cs",
              PK / "ProductKeyOpener.cs", PK / "ProductKeyEnrollment.cs", DL / "VsecIndexPackReader.cs"]
SOURCES = TOOL_FILES + [Path(__file__), HERE / "coupling.py", HERE / "test_runtime" / "Program.cs",
                        HERE / "test_runtime" / "Start.csproj", MEDIA, MEDIA_PROJ, ROOT / PROTOCOL,
                        ROOT / "experiments/approval_binding/run.py", ROOT / "experiments/approval_binding/hardware.py",
                        ROOT / "experiments/k9_vault/vsec_direct/broker.py", ROOT / "experiments/vlm_gate/cosign.py",
                        ROOT / "experiments/datalense_copy/sealed_manifest.py"]
SANDBOX_EXE = "Vsec.Apps.DataLense.SandboxHost.exe"
NO_HANDOFF = "no storage context handoff"


def git(*args):
    return subprocess.check_output(["git", "-C", str(ROOT), *args], text=True).strip()


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build(work: Path) -> dict:
    """The measurement tool, the patched media tool and the test runtime, built into the output folder."""
    def dotnet(project_dir: Path, *extra):
        r = subprocess.run(["dotnet", *extra, "--nologo", "-v", "q"], cwd=project_dir, capture_output=True, text=True, timeout=900)
        (work / f"build-{project_dir.name}.log").write_text(r.stdout + r.stderr)
        if r.returncode != 0:
            raise RuntimeError(f"build of {project_dir.name} failed, see build-{project_dir.name}.log")
    work.mkdir(parents=True, exist_ok=True)
    tool = work / "tool"
    tool.mkdir()
    (tool / "Tool.csproj").write_text(
        '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><OutputType>Exe</OutputType><TargetFramework>net8.0'
        '</TargetFramework><ImplicitUsings>enable</ImplicitUsings><Nullable>enable</Nullable>'
        '<EnableDefaultCompileItems>false</EnableDefaultCompileItems></PropertyGroup><ItemGroup>'
        + "".join(f'<Compile Include="{f}" />' for f in TOOL_FILES) + '</ItemGroup></Project>')
    dotnet(tool, "build", "-c", "Release", "-o", str(tool / "bin"))
    media = work / "media"
    media.mkdir()
    shutil.copy(MEDIA, media / "Program.cs")
    shutil.copy(MEDIA_PROJ, media / "Vsec.MediaChunkPack.csproj")
    dotnet(media, "build", "-c", "Release", "-o", str(media / "bin"))
    rt = work / "runtime-src"
    shutil.copytree(HERE / "test_runtime", rt)
    dotnet(rt, "publish", "-c", "Release", "-o", str(work / "runtime-publish"))
    return {"tool": tool / "bin" / "Tool.dll", "media": media / "bin" / "Vsec.MediaChunkPack.dll",
            "runtime": work / "runtime-publish"}


class Run:
    def __init__(self, a, out: Path):
        self.a, self.out = a, out
        self.op = out / "operator"                 # truth and records; never on the stick
        self.op.mkdir(parents=True)
        self.report = dict(run_id=out.name, mode="soft" if a.soft else "windows", protocol=PROTOCOL, phase="start",
                           os=platform.platform(), python=platform.python_version(), tests={}, expectations={},
                           deviations=[], passed=False)

    # ---------------------------------------------------------------- helpers
    def tool(self, *args, check=True, timeout=900):
        r = subprocess.run(["dotnet", str(self.bin["tool"]), *map(str, args)], capture_output=True, text=True, timeout=timeout)
        if check and r.returncode != 0:
            raise RuntimeError(f"tool {args[0]} exit {r.returncode}: {r.stderr.strip()[-400:]}")
        return r

    def key(self, label=None):
        """The KEY arguments of the tool: Windows' dialog, or the software key with this label."""
        if self.a.soft:
            return ["--soft", self.op / "soft.json", label or "A"]
        return ["--windows"]

    def say(self, text):
        print("\n>>> " + text, flush=True)
        if not self.a.soft and not self.a.no_pause:
            input("Druk op Enter als je klaar bent... ")

    def expect(self, name, ok):
        self.report["expectations"][name] = bool(ok)

    # ---------------------------------------------------------------- the run
    def execute(self):
        a, r = self.a, self.report
        r["git_commit"], r["git_dirty"] = git("rev-parse", "HEAD"), bool(git("status", "--porcelain", "--untracked-files=all"))
        r["sources"] = {p.relative_to(ROOT).as_posix(): sha(p) for p in SOURCES}
        r["phase"] = "build"
        self.bin = build(self.out / "build")
        if not a.soft:
            check = self.tool("check", check=False)
            r["webauthn"] = json.loads(check.stdout)
            if check.returncode != 0:
                raise RuntimeError("Windows WebAuthn API without prf (version 6 or later needed)")
            r["builds"] = {"Start.exe": sha(a.start_dir / "Start.exe"), SANDBOX_EXE: sha(a.datalense_app / SANDBOX_EXE)}
        carrier = a.carrier if not a.soft else self.out / "stick"
        carrier.mkdir(exist_ok=True)
        self.carrier = carrier
        from experiments.datalense_copy import sealed_manifest
        cells = sealed_manifest.cells()
        (self.op / "cells.json").write_text(json.dumps(cells))
        self.truth = {}
        for c in cells:
            self.truth.setdefault(c["invoice"], {})[c["field"]] = c["value"]

        r["phase"] = "provision"
        self.say("Inrichten: Windows vraagt vier keer om een sleutel (A registreren, A geheim, B registreren, B geheim). "
                 "Steek telkens alleen de genoemde sleutel in.")
        enroll = ["--windows"] if not a.soft else ["--soft-enroll", self.op / "soft.json"]
        r["provision"] = json.loads(self.tool("provision", carrier, self.op / "cells.json", self.bin["runtime"],
                                              self.bin["media"], *enroll).stdout)
        r["deviations"].append("The stick is provisioned with the provisioner's shared code (ProductKeyEnrollment, "
                               "VsecKeyFile, the patched media tool) and its formats (runtime.blob, start script), "
                               "not by the full Mother UI; runtime.blob holds a test runtime instead of the Master UI.")
        if not a.soft:
            for f in a.start_dir.iterdir():
                (shutil.copytree if f.is_dir() else shutil.copy2)(f, carrier / f.name)
            shutil.copytree(a.datalense_app, carrier / "DataLens" / "app")
        keys_file = carrier / "start" / "vsec-keys.json"
        lab = carrier / "DataLens" / "runtime" / "lab"
        self.expect("provisioned: 96 packs, two keys with prf", r["provision"]["packs"] == 96 and len(r["provision"]["keys"]) == 2)

        r["phase"] = "T1"
        t1 = json.loads(self.tool("t1", carrier, "--keys", keys_file, *self.key()).stdout)
        r["tests"]["T1"] = t1
        self.expect("T1 K_rt on the 96 packs: 0 of 96", t1["packs"] == 96 and t1["krt_on_packs"] == 0 and t1["krt_tail_on_packs"] == 0)
        self.expect("T1 C_st and its pack key on runtime.blob: not opened", not (t1["cst_old_derivation_on_runtime"]
                    or t1["cst_zero_padded_on_runtime"] or t1["pack_key_on_runtime"]))
        self.expect("T1 controls: K_rt opens runtime.blob, C_st opens 96 packs", t1["control_krt_on_runtime"] and t1["control_cst_on_packs"] == 96)

        r["phase"] = "T4"
        from experiments.product_key import coupling
        r["tests"]["T4"] = {}
        for label in ("A", "B"):
            row = {}
            if not a.soft:
                self.say(f"T4 met sleutel {label}: steek alleen sleutel {label} in. Start.exe vraagt één keer om PIN en aanraking.")
                row["start"] = self.start_all(label)
            self.say(f"T4 met sleutel {label}: nog één sleutelvraag, voor het lezen van de 96 packs.")
            data, summary = coupling.ingest(["dotnet", str(self.bin["tool"]), "ingest", str(lab), "--keys", str(keys_file),
                                             *map(str, self.key(label))])
            row["ingest"] = {"summary": summary, "rows": sum(len(v) for v in data.values()), "equal_to_truth": data == self.truth}
            if label == "A":
                self.data = data
            r["tests"]["T4"][label] = row
            self.expect(f"T4 key {label}: 96 of 96 values", row["ingest"]["equal_to_truth"] and row["ingest"]["rows"] == 96)
            if not a.soft:
                s = row["start"]
                self.expect(f"T4 key {label}: one key request, the runtime starts, DataLense passes the handoff",
                            s["exit_code"] == 0 and s["key_requests"] == 1 and s["answered_by"] == label
                            and s["runtime_started"] and s["datalense_running_after_start"])
        r["deviations"].append("T4: the 96 packs are read by the measurement tool with the patched reader after its own "
                               "key request, because the DataLense query engine does not read the synthetic invoice "
                               "packs; the start itself (one request, runtime, DataLense past the handoff) is measured "
                               "with the patched Start.exe.")

        r["phase"] = "T5"
        (self.op / "no-keys.json").write_text('{"keys": []}')
        stranger = self.tool("ingest", lab, "--keys", keys_file, "--soft", self.op / "no-keys.json", "stranger", check=False)
        r["tests"]["T5"] = {"unregistered_key": {"exit_code": stranger.returncode, "rows": len(stranger.stdout.splitlines())}}
        self.expect("T5 unregistered key: nothing opens", stranger.returncode == 4 and not stranger.stdout.strip())
        r["deviations"].append("T5: the unregistered key is a software key (only keys A and B are at hand); the "
                               "cancelled PIN request is done with a real key.")
        if not a.soft:
            self.say("T5: Start.exe vraagt om de sleutel. ANNULEER die vraag in Windows bewust.")
            s = self.start_all("cancel", expect_cancel=True)
            r["tests"]["T5"]["cancelled"] = s
            self.expect("T5 cancelled PIN: no runtime, no storage", s["exit_code"] == 4 and not s["runtime_started"]
                        and not s["datalense_started"])

        if not a.soft:
            r["phase"] = "T6"
            r["tests"]["T6"] = self.t6(lab)

        r["phase"] = "T7"
        from experiments.approval_binding import run as e34
        work = self.out / "broker"
        work.mkdir()
        if a.soft:
            from experiments.approval_binding.authenticator import SoftwareAuthenticator
            device = SoftwareAuthenticator(e34.RP_ID, e34.ORIGIN, "ES256")
            credential, _ = e34.register_approver(device, "ES256")
            approve, clock = (lambda record, shown: device.get_assertion(e34.challenge(record))), e34.Clock()
        else:
            from experiments.approval_binding.hardware import WallClock
            self.say("T7: de goedkeurder wordt geregistreerd (PIN en aanraking), daarna toont het scherm de taak; "
                     "typ JA als die klopt en bevestig met de sleutel.")
            evidence = {}
            credential, approve = coupling.windows_approver(
                lambda: input("Klopt dit record? Typ JA om de sleutel te gebruiken: ").strip() == "JA", evidence)
            clock = WallClock()
            r["tests"]["T7_counter"] = evidence.get("counter")
        world = coupling.ProductWorld(work, self.data, bytes(credential), clock)
        try:
            t7 = coupling.t7(world, approve, self.truth)
        finally:
            world.close()
        t7["approval"].pop("record", None)
        r["tests"]["T7"] = t7
        for name, ok in t7["expectations"].items():
            self.expect("T7 " + name, ok)

        if not a.soft:
            r["phase"] = "T2"
            self.say("T2: twee starts van alleen de runtime (gewoon, en met VSEC_DEBUG_LOG=1), elk met één sleutelvraag.")
            r["tests"]["T2_starts"] = [self.start(["--app", "runtime"], {}), self.start(["--app", "runtime"], {"VSEC_DEBUG_LOG": "1"})]
            r["phase"] = "T9"
            r["tests"]["T9"] = self.t9()

        r["phase"] = "T2 and T8 search"
        self.say("Zoeken naar de geheimen: één sleutelvraag.")
        local = Path(os.environ.get("LOCALAPPDATA", self.out / "none")) / "VSEC"
        temp = Path(os.environ.get("TEMP", "/nonexistent")) if not a.soft else self.out / "none"
        t2_paths = [local, temp, carrier] if not a.soft else [carrier]
        t8_paths = [world.received, world.audit]
        scan = json.loads(self.tool("scan", "--keys", keys_file, *self.key(), *t2_paths, *t8_paths, timeout=3600).stdout)
        in_t8 = lambda p: any(str(p).startswith(str(q)) for q in t8_paths)
        t2_hits = {p: h for p, h in scan["hits"].items() if not in_t8(p)}
        t8_hits = {p: h for p, h in scan["hits"].items() if in_t8(p)}
        # The stick holds the key file; it must not hold the secrets in the clear, so it is searched as well.
        fp = (self.a.old_fingerprint or "").upper()
        fp_hits = self.search_text(t2_paths, fp) if fp else None
        r["tests"]["T2"] = {"files": scan["files"], "bytes": scan["bytes"], "unreadable": scan["unreadable"], "hits": t2_hits,
                            "old_fingerprint_given": bool(fp), "old_fingerprint_hits": fp_hits,
                            "paths": [str(p) for p in t2_paths]}
        r["tests"]["T8"] = {"hits": t8_hits, "files_received": len(list(world.received.iterdir()))}
        self.expect("T2 no K_rt, C_st or prf output in logs, temp folders or on the stick", not t2_hits)
        if fp:
            self.expect("T2 the old fingerprint appears nowhere", not fp_hits)
        self.expect("T8 nothing the agent received holds K_rt, C_st or the prf output", not t8_hits)
        if a.soft:
            r["deviations"].append("Soft dry run: T2 searches the simulated stick only; T4 (start), T5 (cancelled "
                                   "PIN), T6 and T9 need Windows and are not run.")

        r["phase"] = "T3"
        copy = self.out / "copy-without-key"
        shutil.copytree(carrier, copy, ignore=shutil.ignore_patterns("System Volume Information"))
        cand = ["--candidate", fp] if fp else []
        t3 = json.loads(self.tool("observe", copy, *cand).stdout)
        r["tests"]["T3"] = dict(t3, old_fingerprint_given=bool(fp))
        self.expect("T3 copy without a key: no context, 0 of 96 packs, runtime.blob closed",
                    t3["candidates_that_open_something"] == 0 and t3["most_packs_opened"] == 0 and not t3["runtime_opened"])
        shutil.rmtree(copy)
        r["phase"] = "complete"
        r["passed"] = all(r["expectations"].values())

    # ---------------------------------------------------------------- Windows parts
    def log_lines(self):
        log = Path(os.environ["LOCALAPPDATA"]) / "VSEC" / "bootstrapper.log"
        return log.read_text(encoding="utf-8", errors="replace").splitlines() if log.exists() else []

    def running(self, image):
        out = subprocess.run(["tasklist", "/FI", f"IMAGENAME eq {image}", "/FO", "CSV", "/NH"], capture_output=True, text=True).stdout
        return [int(line.split('","')[1]) for line in out.splitlines() if line.startswith(f'"{image}"')]

    def start(self, args, env_extra, label="", wait_runtime=None):
        """Start.exe from the stick; returns exit code, the new log lines and whether the test runtime started."""
        marker = self.op / f"runtime-started-{uuid.uuid4().hex[:8]}.json"
        env = dict(os.environ, VSEC_PRODUCT_TEST_MARKER=str(marker), **env_extra)
        before = len(self.log_lines())
        proc = subprocess.Popen([str(self.carrier / "Start.exe"), *args], env=env)
        code = proc.wait(timeout=600)
        lines = self.log_lines()[before:]
        return dict(args=args, exit_code=code, runtime_started=marker.exists(),
                    key_requests=sum("step 3: key request" in l for l in lines),
                    answered_by=next((l.split("key ")[1].split(" ")[0] for l in lines if " answered" in l), None),
                    datalense_started=any("step 4: DataLense start" in l for l in lines),
                    log_lines=[l.split("] ", 1)[-1] for l in lines])

    def start_all(self, label, expect_cancel=False):
        before = set(self.running(SANDBOX_EXE))
        s = self.start([], {}, label)
        time.sleep(5)
        started = [pid for pid in self.running(SANDBOX_EXE) if pid not in before]
        s["datalense_running_after_start"] = bool(started)          # a refused handoff exits at once with code 3
        for pid in started:
            subprocess.run(["taskkill", "/PID", str(pid), "/F"], capture_output=True)
        return s

    def t6(self, lab):
        """Both start paths of the app without a valid handoff, also with an old context variable; then through Start.exe."""
        exe = self.carrier / "DataLens" / "app" / SANDBOX_EXE
        lab_value = "E0D55EA5749C19B0E9DC0164CFBC6B0E628D4A47E4A9BE2200000000"
        rows = {}
        for name, (headless, stdin, ctx) in {
            "headless, no input, old fingerprint set": (True, b"", self.a.old_fingerprint or lab_value),
            "headless, no input, fixed lab value set": (True, b"", lab_value),
            "headless, wrong marker": (True, b"VSECCTX0" + bytes(28), lab_value),
            "window, no input, old fingerprint set": (False, b"", self.a.old_fingerprint or lab_value),
            "window, wrong marker": (False, b"VSECCTX0" + bytes(28), lab_value),
        }.items():
            out = self.op / f"t6-{uuid.uuid4().hex[:8]}.json"
            args = [str(exe)] + (["--headless-measure", "--out", str(out)] if headless else [])
            env = dict(os.environ, VSEC_DATALENSE_LAB_ROOT=str(lab), VSEC_DATALENSE_HARDWARE_CONTEXT_HEX=ctx)
            p = subprocess.Popen(args, stdin=subprocess.PIPE, env=env)
            p.stdin.write(stdin)
            p.stdin.close()
            try:
                code = p.wait(timeout=60)
            except subprocess.TimeoutExpired:
                p.kill()
                code = "still running after 60 s"
            refusal = json.loads(out.read_text()).get("Error") if out.exists() else None
            rows[name] = {"exit_code": code, "refusal": refusal}
            self.expect(f"T6 {name}: stops", code == 3 and (not headless or refusal == NO_HANDOFF))
        out = self.op / "t6-through-start.json"
        self.say("T6: DataLense via Start.exe (meetroute), één sleutelvraag.")
        s = self.start(["--app", "datalense", "--", "--headless-measure", "--out", str(out)], {})
        result = json.loads(out.read_text()) if out.exists() else None
        rows["through Start.exe, headless"] = {"start": s, "result": result}
        self.expect("T6 through Start.exe: the measurement path runs past the handoff",
                    result is not None and result.get("Error") != NO_HANDOFF)
        r = rows["through Start.exe, headless"]
        r["note"] = ("The measurement path then runs the DataLense query on the synthetic invoice packs; its result "
                     "is recorded, not judged.")
        return rows

    def t9(self):
        root = Path(os.environ["TEMP"]) / "VSEC"
        listing = lambda: sorted(p.name for p in root.glob("runtime-*")) if root.exists() else []
        rows = {"after normal exits": listing()}
        self.say("T9: een start van de runtime die blijft draaien; daarna wordt Start.exe geforceerd gestopt. Eén sleutelvraag.")
        marker = self.op / "t9-runtime.json"
        env = dict(os.environ, VSEC_PRODUCT_TEST_MARKER=str(marker), VSEC_PRODUCT_TEST_WAIT="120")
        proc = subprocess.Popen([str(self.carrier / "Start.exe"), "--app", "runtime"], env=env)
        for _ in range(300):
            if marker.exists():
                break
            time.sleep(1)
        rows["while running"] = listing()
        proc.kill()
        time.sleep(2)
        rows["after forced stop of Start.exe (runtime still running)"] = listing()
        if marker.exists():
            subprocess.run(["taskkill", "/PID", str(json.loads(marker.read_text())["pid"]), "/F"], capture_output=True)
        time.sleep(2)
        rows["after the runtime was stopped too"] = listing()
        rows["note"] = "Recorded without an expectation (protocol, T9); the next start removes earlier extracts."
        return rows

    def search_text(self, paths, needle):
        hits, forms = [], [needle.encode(), needle.lower().encode(), needle.encode("utf-16-le"), needle.lower().encode("utf-16-le")]
        for root in paths:
            for p in (Path(root).rglob("*") if Path(root).is_dir() else [Path(root)]):
                try:
                    data = p.read_bytes() if p.is_file() else b""
                except OSError:
                    continue
                if any(f in data for f in forms):
                    hits.append(str(p))
        return hits


def check(a) -> list[str]:
    problems = []
    if shutil.which("dotnet") is None:
        problems.append(".NET 8 SDK not found (dotnet)")
    if not a.soft and bool(git("status", "--porcelain", "--untracked-files=all")):
        problems.append("the checkout is not clean")
    if a.out and Path(a.out).resolve().is_relative_to(ROOT.resolve()):
        problems.append("--out must be outside the checkout")
    if not a.soft:
        if platform.system() != "Windows":
            problems.append("the hardware run needs Windows")
        if not a.carrier or not a.carrier.exists():
            problems.append("--carrier not found")
        elif [p for p in a.carrier.iterdir() if p.name != "System Volume Information"]:
            problems.append("--carrier is not empty (use a new, empty test stick)")
        if not a.start_dir or not (a.start_dir / "Start.exe").exists():
            problems.append("--start-dir must hold the patched Start.exe")
        if not a.datalense_app or not (a.datalense_app / SANDBOX_EXE).exists():
            problems.append(f"--datalense-app must hold the patched {SANDBOX_EXE}")
        if a.old_fingerprint and (len(a.old_fingerprint) != 56 or any(c not in "0123456789abcdefABCDEF" for c in a.old_fingerprint)):
            problems.append("--old-fingerprint must be 56 hex characters")
    return problems


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--check", action="store_true")
    p.add_argument("--soft", action="store_true", help="dry run with software keys, without the Windows parts")
    p.add_argument("--carrier", type=Path)
    p.add_argument("--start-dir", type=Path)
    p.add_argument("--datalense-app", type=Path)
    p.add_argument("--old-fingerprint")
    p.add_argument("--out", type=Path, default=ROOT.parent / "product-key-metingen")
    p.add_argument("--no-pause", action="store_true", help=argparse.SUPPRESS)
    a = p.parse_args(argv)
    problems = check(a)
    if a.check:
        print("\n".join(problems) if problems else
              "OK: voorwaarden in orde. De run controleert daarna eerst de WebAuthn-versie van Windows (prf vraagt 6 of hoger).")
        return 1 if problems else 0
    if problems:
        print("\n".join(problems), file=sys.stderr)
        return 1
    run_id = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ-") + uuid.uuid4().hex[:8]
    out = a.out / run_id
    run = Run(a, out)
    try:
        run.execute()
    except (Exception, KeyboardInterrupt) as error:
        run.report["error"] = f"{type(error).__name__}: {error}"
        print(run.report["error"], file=sys.stderr)
    finally:
        (out / "stdout.json").write_text(json.dumps(run.report, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
        shutil.rmtree(out / "build", ignore_errors=True)
        (out / "manifest.json").write_text(json.dumps({
            "artifacts": {q.relative_to(out).as_posix(): sha(q) for q in sorted(out.rglob("*")) if q.is_file()},
            "sources": run.report.get("sources")}, indent=2))
    print(out, "PASS" if run.report["passed"] else "INCOMPLETE / FAIL")
    return 0 if run.report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
