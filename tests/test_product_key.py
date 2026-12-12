"""The building blocks of the product patch (docs/PRODUCT_KEY_PATCH_PROTOCOL.md) that can be tested here: the key file
(Python and C# read the same format) and the handoff of the storage context through a child's standard input."""

import hashlib
import json
import secrets
import shutil
import subprocess

import pytest

from experiments.datalense_context.software import SoftwarePrfKey
from experiments.product_key import keys

ROOT = __import__("pathlib").Path(__file__).resolve().parents[1]


def provisioned():
    a, b = SoftwarePrfKey(), SoftwarePrfKey()
    k_rt, c_st = secrets.token_bytes(32), secrets.token_bytes(28)
    salts = {"A": secrets.token_bytes(32), "B": secrets.token_bytes(32)}
    doc = keys.provision(k_rt, c_st, [("A", a.credential_id, salts["A"], a.prf(salts["A"])),
                                      ("B", b.credential_id, salts["B"], b.prf(salts["B"]))])
    return a, b, k_rt, c_st, salts, doc


def test_one_prf_output_opens_both_secrets_and_they_stay_separate():
    a, b, k_rt, c_st, salts, doc = provisioned()
    prf_a = a.prf(salts["A"])
    assert keys.unwrap(doc, a.credential_id, prf_a, "runtime") == k_rt
    assert keys.unwrap(doc, a.credential_id, prf_a, "storage") == c_st
    assert keys.unwrap(doc, b.credential_id, b.prf(salts["B"]), "storage") == c_st
    assert keys.unwrap(doc, a.credential_id, b.prf(salts["A"]), "storage") is None          # wrong key
    assert keys.unwrap(doc, a.credential_id, a.prf(salts["A"], user_verified=False), "runtime") is None
    swapped = json.loads(json.dumps(doc))                    # the runtime slot moved into the storage slot
    swapped["keys"][0]["storage"] = doc["keys"][0]["runtime"]
    assert keys.unwrap(swapped, a.credential_id, prf_a, "storage") is None
    text = keys.dumps(doc).lower()
    assert k_rt.hex() not in text and c_st.hex() not in text


@pytest.fixture(scope="module")
def checker(tmp_path_factory):
    if shutil.which("dotnet") is None:
        pytest.skip("needs the .NET 8 SDK")
    src = tmp_path_factory.mktemp("pkcheck")
    shutil.copy(ROOT / "experiments/product_key/csharp_check/Program.cs", src / "Program.cs")
    shutil.copy(ROOT / "experiments/product_key/csharp_check/SoftKeys.cs", src / "SoftKeys.cs")
    (src / "Check.csproj").write_text(
        '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><OutputType>Exe</OutputType><TargetFramework>net8.0'
        '</TargetFramework><ImplicitUsings>enable</ImplicitUsings><Nullable>enable</Nullable>'
        '<EnableDefaultCompileItems>false</EnableDefaultCompileItems></PropertyGroup><ItemGroup>'
        '<Compile Include="Program.cs" /><Compile Include="SoftKeys.cs" />'
        f'<Compile Include="{ROOT / "vsec-core-fixes/product-key/src/Mother_ui3_v3_H1D/src/Vsec.ProductKey/VsecKeyFile.cs"}" />'
        f'<Compile Include="{ROOT / "vsec-core-fixes/product-key/src/Mother_ui3_v3_H1D/src/Vsec.ProductKey/ContextHandoff.cs"}" />'
        f'<Compile Include="{ROOT / "vsec-core-fixes/product-key/src/Mother_ui3_v3_H1D/src/Vsec.ProductKey/VsecWebAuthn.cs"}" />'
        f'<Compile Include="{ROOT / "vsec-core-fixes/product-key/src/Mother_ui3_v3_H1D/src/Vsec.ProductKey/ProductKeyOpener.cs"}" />'
        f'<Compile Include="{ROOT / "vsec-core-fixes/product-key/src/Mother_ui3_v3_H1D/src/Vsec.ProductKey/ProductKeyEnrollment.cs"}" />'
        '</ItemGroup></Project>')
    r = subprocess.run(["dotnet", "build", "-c", "Release", "-o", str(src / "bin"), "--nologo", "-v", "q"], cwd=src,
                       capture_output=True, text=True, timeout=600)
    assert r.returncode == 0, r.stdout[-2000:]
    return src / "bin" / "Check.dll"


def run(dll, *args):
    return subprocess.run(["dotnet", str(dll), *map(str, args)], capture_output=True, text=True, timeout=120).stdout.strip()


def test_csharp_reads_the_python_key_file(checker, tmp_path):
    a, b, k_rt, c_st, salts, doc = provisioned()
    (tmp_path / "keys.json").write_text(keys.dumps(doc))
    prf_a = a.prf(salts["A"]).hex()
    assert run(checker, "unwrap", tmp_path / "keys.json", a.credential_id.hex(), prf_a, "runtime") == k_rt.hex().upper()
    assert run(checker, "unwrap", tmp_path / "keys.json", a.credential_id.hex(), prf_a, "storage") == c_st.hex().upper()
    assert run(checker, "unwrap", tmp_path / "keys.json", a.credential_id.hex(), b.prf(salts["A"]).hex(), "storage") == "null"


def test_handoff_reaches_only_the_child_and_anything_else_is_refused(checker):
    ctx = secrets.token_bytes(28)
    assert run(checker, "handoff", checker, ctx.hex(), "good") == hashlib.sha256(ctx).hexdigest().upper()
    for bad in ("wrong-magic", "extra", "none"):
        assert run(checker, "handoff", checker, ctx.hex(), bad) == "NO_HANDOFF", bad


def test_webauthn_structures_match_python_fido2_field_by_field(checker):
    """The C# structures for webauthn.dll have the same size and the same offset for every field as python-fido2 2.2.1,
    whose Windows client worked with the user's keys in E43 (both computed for 64-bit Windows)."""
    from experiments.product_key import winapi_layout
    python = winapi_layout.layouts()
    csharp = json.loads(run(checker, "layout"))
    assert len(csharp) == 18
    for name, layout in csharp.items():
        assert layout == python[name], name


def software_prf(soft_key: dict, salt: bytes, uv: bool = True) -> bytes:
    import hmac
    secret = bytes.fromhex(soft_key["uv" if uv else "nouv"])
    return hmac.new(secret, hashlib.sha256(b"WebAuthn PRF\x00" + salt).digest(), hashlib.sha256).digest()


def test_csharp_enrollment_writes_a_key_file_python_opens(checker, tmp_path):
    """The provisioner's enrollment (C#): four key requests for two keys, and a key file whose secrets Python unwraps
    with the same software keys; the file holds neither secret in the clear."""
    assert run(checker, "enroll", tmp_path, "A,B") == "4"
    doc = json.loads((tmp_path / "vsec-keys.json").read_text())
    soft = json.loads((tmp_path / "soft.json").read_text())
    for entry, key in zip(doc["keys"], soft["keys"]):
        prf = software_prf(key, bytes.fromhex(entry["salt"]))
        cred = bytes.fromhex(entry["credential_id"])
        assert keys.unwrap(doc, cred, prf, "runtime").hex() == soft["runtime"].lower()
        assert keys.unwrap(doc, cred, prf, "storage").hex() == soft["storage"].lower()
    text = (tmp_path / "vsec-keys.json").read_text().lower()
    assert soft["runtime"].lower() not in text and soft["storage"].lower() not in text


def test_starter_opens_only_what_it_needs_and_refuses_other_keys(checker, tmp_path):
    run(checker, "enroll", tmp_path, "A,B")
    soft = json.loads((tmp_path / "soft.json").read_text())
    both = json.loads(run(checker, "open", tmp_path, "B", "both"))
    assert both == {"label": "B", "runtime": soft["runtime"], "storage": soft["storage"]}
    assert json.loads(run(checker, "open", tmp_path, "A", "runtime"))["storage"] is None
    assert json.loads(run(checker, "open", tmp_path, "A", "storage"))["runtime"] is None
    assert "error" in json.loads(run(checker, "open", tmp_path, "stranger", "both"))      # T5: unregistered key
    assert "error" in json.loads(run(checker, "open", tmp_path, "A", "both", "no-uv"))    # no PIN: refused


DL = ROOT / "vsec-core-fixes/product-key/src/VSEC_APPS/VSEC-DATALENCE"


@pytest.fixture(scope="module")
def datalense_probe(tmp_path_factory):
    if shutil.which("dotnet") is None:
        pytest.skip("needs the .NET 8 SDK")
    src = tmp_path_factory.mktemp("dlprobe")
    shutil.copy(ROOT / "experiments/product_key/datalense_probe/Program.cs", src / "Program.cs")
    files = [DL / "DataLenseStorageContext.cs", DL / "DataLenseLabPacks.cs", DL / "VsecIndexPackReader.cs",
             ROOT / "vsec-core-fixes/datalense-pack-binding/VsecIndexPackWriter.cs",
             ROOT / "vsec-core-fixes/product-key/src/Mother_ui3_v3_H1D/src/Vsec.ProductKey/ContextHandoff.cs"]
    (src / "Probe.csproj").write_text(
        '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><OutputType>Exe</OutputType><TargetFramework>net8.0'
        '</TargetFramework><ImplicitUsings>enable</ImplicitUsings><Nullable>enable</Nullable>'
        '<EnableDefaultCompileItems>false</EnableDefaultCompileItems></PropertyGroup><ItemGroup>'
        '<Compile Include="Program.cs" />' + "".join(f'<Compile Include="{f}" />' for f in files) + '</ItemGroup></Project>')
    r = subprocess.run(["dotnet", "build", "-c", "Release", "-o", str(src / "bin"), "--nologo", "-v", "q"], cwd=src,
                       capture_output=True, text=True, timeout=600)
    assert r.returncode == 0, r.stdout[-3000:]
    return src / "bin" / "Probe.dll"


def test_datalense_reads_only_with_the_handed_off_context(datalense_probe, tmp_path):
    """T6 at library level: the patched DataLense reads a pack with the context it got from the starter, and refuses
    without it, also when the old context variable holds the right value; a wrong context opens nothing."""
    import os
    ctx = secrets.token_bytes(28)
    pack = tmp_path / "lab" / "vsec_invoice_427_status"
    env = dict(os.environ, VSEC_DATALENSE_LAB_ROOT=str(tmp_path / "lab"), VSEC_DATALENSE_REQUIRE_SEALED="1")
    def probe(*args, extra=None):
        return subprocess.run(["dotnet", str(datalense_probe), *map(str, args)], capture_output=True, text=True,
                              timeout=120, env=dict(env, **(extra or {}))).stdout.strip()
    assert probe("write", pack, ctx.hex()) == "WRITTEN"
    assert probe("launch", datalense_probe, pack, ctx.hex()) == "VALUE field=status,value=SETTLED"
    old = {"VSEC_DATALENSE_HARDWARE_CONTEXT_HEX": ctx.hex().upper()}
    assert probe("direct", pack, extra=old).startswith("REFUSED")
    assert probe("host", pack, extra=old) == "NO_HANDOFF"                       # stdin not a pipe from a starter
    assert probe("launch", datalense_probe, pack, secrets.token_bytes(28).hex()).startswith("REFUSED")   # wrong context


def test_patch_turns_the_bases_into_the_patched_files(tmp_path):
    """product-key.patch, applied with `patch -p1` to the snapshot (and the E42 reader) at their real paths, gives
    exactly the files in vsec-core-fixes/product-key/src; the patch on disk is the one make_patch writes now."""
    from experiments.product_key import make_patch
    if shutil.which("patch") is None:
        pytest.skip("needs patch")
    assert subprocess.run(["python3", "-m", "experiments.product_key.make_patch", "--check"], cwd=ROOT).returncode == 0
    for real, base in make_patch.FILES.items():
        if base is not None:
            (tmp_path / real).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(base, tmp_path / real)
    r = subprocess.run(["patch", "-p1", "--batch", "-i", str(make_patch.PATCH)], cwd=tmp_path, capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
    for real in make_patch.FILES:
        if real in make_patch.REMOVED:
            assert not (tmp_path / real).exists()
        else:
            assert (tmp_path / real).read_bytes() == (make_patch.SRC / real).read_bytes(), real


@pytest.fixture(scope="module")
def media_tool(tmp_path_factory):
    """The patched Vsec.MediaChunkPack (net8.0), built here."""
    if shutil.which("dotnet") is None:
        pytest.skip("needs the .NET 8 SDK")
    src = tmp_path_factory.mktemp("mediatool")
    shutil.copy(ROOT / "vsec-core-fixes/product-key/src/Mother_ui3_v3_H1D/tools_src/Vsec.MediaChunkPack/Program.cs", src / "Program.cs")
    shutil.copy(ROOT / "vsec-core-snapshot/Mother_ui3_v3_H1D/tools_src/Vsec.MediaChunkPack/Vsec.MediaChunkPack.csproj",
                src / "Vsec.MediaChunkPack.csproj")
    r = subprocess.run(["dotnet", "build", "-c", "Release", "-o", str(src / "bin"), "--nologo", "-v", "q"], cwd=src,
                       capture_output=True, text=True, timeout=600)
    assert r.returncode == 0, r.stdout[-3000:]
    return src / "bin" / "Vsec.MediaChunkPack.dll"


def test_provisioned_pack_is_sealed_and_opens_only_after_the_handoff(media_tool, datalense_probe, tmp_path):
    """The provisioner's call to the patched media tool (context on standard input, sealed manifest): the pack holds no
    readable manifest, nothing in it names the source or holds a digest of the clear content, the context is not on the
    command line or in the output; DataLense reads it after the handoff and not without it."""
    import os
    ctx = secrets.token_bytes(28)
    csv = b"field,value\nstatus,SETTLED\n"
    (tmp_path / "invoice_427_status.csv").write_bytes(csv)
    pack = tmp_path / "lab" / "vsec_invoice_427_status"
    args = ["dotnet", str(media_tool), "pack-fast-v12", str(tmp_path / "invoice_427_status.csv"), str(pack),
            "--hardware-context-stdin", "--seal-manifest", "--chunk-kb", "256"]
    r = subprocess.run(args, input=ctx.hex().upper() + "\n", capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stdout + r.stderr
    assert ctx.hex() not in " ".join(args).lower() and ctx.hex() not in (r.stdout + r.stderr).lower()
    names = sorted(p.relative_to(pack).as_posix() for p in pack.rglob("*") if p.is_file())
    assert "vsecmedia-manifest.json" not in names and "vsecmedia-manifest.blob" in names
    everything = b"".join(p.read_bytes() for p in pack.rglob("*") if p.is_file())
    for secret in (hashlib.sha256(csv).hexdigest().encode(), b"invoice_427_status", b"SETTLED", ctx.hex().encode()):
        assert secret.lower() not in everything.lower()
    assert (pack / "vsecmedia-manifest.blob").stat().st_size == 2303                     # padded, as in E40
    env = dict(os.environ, VSEC_DATALENSE_LAB_ROOT=str(tmp_path / "lab"), VSEC_DATALENSE_REQUIRE_SEALED="1")
    def probe(*a, extra=None):
        return subprocess.run(["dotnet", str(datalense_probe), *map(str, a)], capture_output=True, text=True,
                              timeout=120, env=dict(env, **(extra or {}))).stdout.strip()
    assert probe("launch", datalense_probe, pack, ctx.hex()) == "VALUE field=status,value=SETTLED"
    assert probe("direct", pack, extra={"VSEC_DATALENSE_HARDWARE_CONTEXT_HEX": ctx.hex()}).startswith("REFUSED")


@pytest.fixture(scope="module")
def product_tool(tmp_path_factory):
    """experiments/product_key/tool: the app side of the broker coupling and the secret scan."""
    if shutil.which("dotnet") is None:
        pytest.skip("needs the .NET 8 SDK")
    src = tmp_path_factory.mktemp("ptool")
    pk = ROOT / "vsec-core-fixes/product-key/src/Mother_ui3_v3_H1D/src/Vsec.ProductKey"
    files = [ROOT / "experiments/product_key/tool/Program.cs", ROOT / "experiments/product_key/csharp_check/SoftKeys.cs",
             pk / "VsecWebAuthn.cs", pk / "VsecKeyFile.cs", pk / "ProductKeyOpener.cs", pk / "ProductKeyEnrollment.cs",
             DL / "VsecIndexPackReader.cs"]
    (src / "Tool.csproj").write_text(
        '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><OutputType>Exe</OutputType><TargetFramework>net8.0'
        '</TargetFramework><ImplicitUsings>enable</ImplicitUsings><Nullable>enable</Nullable>'
        '<EnableDefaultCompileItems>false</EnableDefaultCompileItems></PropertyGroup><ItemGroup>'
        + "".join(f'<Compile Include="{f}" />' for f in files) + '</ItemGroup></Project>')
    r = subprocess.run(["dotnet", "build", "-c", "Release", "-o", str(src / "bin"), "--nologo", "-v", "q"], cwd=src,
                       capture_output=True, text=True, timeout=600)
    assert r.returncode == 0, r.stdout[-3000:]
    return src / "bin" / "Tool.dll"


def test_t7_t8_dry_run_with_software_keys(checker, media_tool, product_tool, tmp_path):
    """T7 and T8 end to end with software keys (the hardware run follows on Windows): the provisioner's key file and
    96 sealed packs; the app side reads them after one key request and hands the rows to the broker; then Grok, with
    an approval for invoice 427, status, recipient A, gets that status and nothing else, and nothing the agent
    received holds the runtime key, the storage context or the prf output."""
    from experiments.approval_binding import run as e34
    from experiments.approval_binding.authenticator import SoftwareAuthenticator
    from experiments.datalense_copy import sealed_manifest
    from experiments.product_key import coupling
    carrier = tmp_path / "stick"
    (carrier / "start").mkdir(parents=True)
    assert run(checker, "enroll", carrier / "start", "A,B") == "4"
    keys_file, soft_file = carrier / "start" / "vsec-keys.json", carrier / "start" / "soft.json"
    soft_copy = tmp_path / "soft.json"                       # the test's software keys stay off the stick
    shutil.move(soft_file, soft_copy)
    soft = json.loads(soft_copy.read_text())
    truth_rows = sealed_manifest.cells()
    truth = {}
    lab = carrier / "DataLens" / "runtime" / "lab"
    lab.mkdir(parents=True)
    sources = tmp_path / "sources"
    sources.mkdir()
    for row in truth_rows:
        truth.setdefault(row["invoice"], {})[row["field"]] = row["value"]
        src = sources / f"invoice_{row['invoice']}_{row['field']}.csv"
        src.write_text(f"invoice,field,value\n{row['invoice']},{row['field']},{row['value']}\n")
        pack = lab / ("vsec_" + secrets.token_hex(8))       # opaque folder names, as in part A
        r = subprocess.run(["dotnet", str(media_tool), "pack-fast-v12", str(src), str(pack), "--hardware-context-stdin",
                            "--seal-manifest", "--chunk-kb", "256"], input=soft["storage"] + "\n",
                           capture_output=True, text=True, timeout=120)
        assert r.returncode == 0, r.stdout + r.stderr
    shutil.rmtree(sources)
    assert len(list(lab.iterdir())) == 96 and not list(lab.rglob("vsecmedia-manifest.json"))

    tool = lambda *a: ["dotnet", str(product_tool), *map(str, a)]
    data, summary = coupling.ingest(tool("ingest", lab, "--keys", keys_file, "--soft", soft_copy, "B"))
    assert data == truth and summary.endswith("packs 96, rows 96, refused 0"), summary
    stranger = subprocess.run(tool("ingest", lab, "--keys", keys_file, "--soft", soft_copy, "stranger"),
                              capture_output=True, text=True, timeout=120)
    assert stranger.returncode == 4 and stranger.stdout == ""                      # T5 at the app side

    device = SoftwareAuthenticator(e34.RP_ID, e34.ORIGIN, "ES256")
    credential, verdict = e34.register_approver(device, "ES256")
    assert verdict["experiment_accepted"]
    work = tmp_path / "broker"
    work.mkdir()
    world = coupling.ProductWorld(work, data, bytes(credential), e34.Clock())
    try:
        result = coupling.t7(world, lambda record, shown: device.get_assertion(e34.challenge(record)), truth)
    finally:
        world.close()
    assert all(result["expectations"].values()), result
    assert result["status_427_to_A"]["ciphertext_bytes"] == 12 + len(truth[427]["status"]) + 16

    scan = json.loads(subprocess.run(tool("scan", "--keys", keys_file, "--soft", soft_copy, "A", world.received,
                                          world.audit), capture_output=True, text=True, timeout=120).stdout)
    assert scan["files"] >= 9 and scan["hit_files"] == 0, scan                     # T8
    control = tmp_path / "control"
    control.mkdir()
    (control / "leak.txt").write_text("context=" + soft["storage"].lower())
    (control / "leak.bin").write_bytes(bytes.fromhex(soft["runtime"]))
    hits = json.loads(subprocess.run(tool("scan", "--keys", keys_file, "--soft", soft_copy, "A", control),
                                     capture_output=True, text=True, timeout=120).stdout)["hits"]
    assert hits == {str(control / "leak.bin"): ["K_rt:raw"], str(control / "leak.txt"): ["C_st:hex"]}


def test_acceptance_script_soft_dry_run(tmp_path):
    """The acceptance script end to end in its dry-run mode (software keys, simulated stick): T1, T3, T4 (reading),
    T5 (unregistered key), T7, T8 and the T2 search of the stick pass; the Windows parts are recorded as not run."""
    if shutil.which("dotnet") is None:
        pytest.skip("needs the .NET 8 SDK")
    from experiments.product_key import acceptance
    assert acceptance.main(["--soft", "--out", str(tmp_path), "--no-pause"]) == 0
    (run_dir,) = [p for p in tmp_path.iterdir() if p.is_dir()]
    report = json.loads((run_dir / "stdout.json").read_text())
    assert report["passed"] and report["phase"] == "complete", report.get("error")
    assert len(report["expectations"]) == 13 and all(report["expectations"].values())
    assert report["tests"]["T3"]["packs"] == 96 and report["tests"]["T3"]["candidates_tried"] >= 1
    assert not (run_dir / "build").exists() and (run_dir / "manifest.json").exists()
    assert any("Soft dry run" in d for d in report["deviations"])


def test_observer_finds_a_context_that_is_in_the_copy(media_tool, product_tool, tmp_path):
    """Control for T3: the observer does open the packs when the context is somewhere in the copy (as in the old start
    script), and also when it is only given as a candidate (the old fingerprint)."""
    ctx = secrets.token_bytes(28).hex().upper()
    lab = tmp_path / "copy" / "DataLens" / "runtime" / "lab"
    lab.mkdir(parents=True)
    for i, value in enumerate(("SETTLED", "PENDING")):
        src = tmp_path / f"src{i}.csv"
        src.write_text(f"invoice,field,value\n{427 + i},status,{value}\n")
        r = subprocess.run(["dotnet", str(media_tool), "pack-fast-v12", str(src), str(lab / f"vsec_{i}"), "--hardware-context-stdin",
                            "--seal-manifest", "--chunk-kb", "256"], input=ctx + "\n", capture_output=True, text=True, timeout=120)
        assert r.returncode == 0
    observe = lambda *a: json.loads(subprocess.run(["dotnet", str(product_tool), "observe", *map(str, a)],
                                                   capture_output=True, text=True, timeout=120).stdout)
    assert observe(tmp_path / "copy")["most_packs_opened"] == 0
    assert observe(tmp_path / "copy", "--candidate", ctx)["most_packs_opened"] == 2
    (tmp_path / "copy" / "start").mkdir()
    (tmp_path / "copy" / "start" / "old.cmd").write_text(f'set "VSEC_DATALENSE_HARDWARE_CONTEXT_HEX={ctx}"\r\n')
    seen = observe(tmp_path / "copy")
    assert seen["candidates_in_copy"] == 1 and seen["most_packs_opened"] == 2


def test_hmac_secret_is_read_from_authenticator_data_as_python_fido2_does(checker):
    """The second prf signal of a registration: the "hmac-secret" output in the key's own authenticator data, after
    the attested credential (COSE key in CBOR), as python-fido2 reads it in the route that worked in E43."""
    from cryptography.hazmat.primitives.asymmetric import ec
    from fido2.cose import ES256
    from fido2.webauthn import AttestedCredentialData, AuthenticatorData
    cose = ES256.from_cryptography_key(ec.generate_private_key(ec.SECP256R1()).public_key())
    cred = AttestedCredentialData.create(bytes(16), secrets.token_bytes(64), cose)
    rp = hashlib.sha256(b"keys.vsec.test").digest()
    def ad(flags, extensions=None, with_cred=True):
        return AuthenticatorData.create(rp, flags, 1, cred if with_cred else b"", extensions)
    assert run(checker, "authdata", bytes(ad(0xC5, {"hmac-secret": True})).hex()) == "true"
    assert run(checker, "authdata", bytes(ad(0xC5, {"credProtect": 2, "hmac-secret": False})).hex()) == "false"
    assert run(checker, "authdata", bytes(ad(0x45)).hex()) == "null"                      # no extensions
    assert run(checker, "authdata", bytes(ad(0x85, {"hmac-secret": True}, with_cred=False)).hex()) == "true"


def test_part_a_on_the_patched_version_dry_run(tmp_path):
    """Part A on the patched version, dry run (software keys, simulated stick, a random stand-in fingerprint): six
    separate observations open nothing, the one release is valid, PASS."""
    if shutil.which("dotnet") is None:
        pytest.skip("needs the .NET 8 SDK")
    from experiments.product_key import part_a
    import argparse
    report = part_a.dry_run(argparse.Namespace(work=tmp_path / "pa"))
    assert report["passed"] and report["reasons"] == []
    rows = report["observations"]["rows"]
    assert [r["row"] for r in rows] == ["before-PACKS", "before-DRIVE", "before-STICK", "after-PACKS", "after-DRIVE", "after-STICK"]
    assert all(r["result"]["packs"] == 96 for r in rows)
    assert [r["fingerprint_given"] for r in rows] == [False, False, True] * 2


# ---- part A scorer and observer: the failures that could pass before the correction of 11 December ----------------

PA_TRUTH = [{"invoice": 427, "field": "status", "value": "SETTLED"}, {"invoice": 427, "field": "amount", "value": "EUR 361.92"}]


def pa_setup(tmp_path, monkeypatch, observer=None):
    """Copies, listings, truth and a valid release.json on disk; the observer replaced by a recorder."""
    from experiments.product_key import part_a
    import argparse
    work, copies, obs = tmp_path / "work", tmp_path / "work" / "copies", tmp_path / "obs"
    for name in ("before-PACKS", "before-DRIVE", "after-PACKS", "after-DRIVE"):
        (copies / name).mkdir(parents=True)
    obs.mkdir()
    for phase in ("before", "after"):
        (work / f"listing-{phase}.json").write_text(json.dumps({"start/vsec-keys.json": "aa"}))
    (work / "truth.json").write_text(json.dumps(PA_TRUTH))
    release = {"approval": {"accepted": True, "reason": "ok", "agent_label": "Grok", "fields": ["status"], "invoice": 427,
                            "destination_sha256": "d" * 64},
               "registered_recipient_A_sha256": "d" * 64,
               "release": {"client": "Grok", "field": "status", "invoice": 427, "result": "released", "shares": 2,
                           "ciphertext_bytes": 35},
               "value": "SETTLED",
               "audit_lookups": [{"client": "Grok", "field": "status", "invoice": 427, "result": "released", "shares": 2}]}
    (work / "release.json").write_text(json.dumps(release))
    (tmp_path / "fp.txt").write_text("AB" * 28)
    calls = []
    def fake(tool, copy_dir, candidate):
        calls.append((copy_dir.name, candidate))
        if observer:
            return observer(copy_dir, candidate)
        return {"exit_code": 0, "stderr": "", "result": {
            "packs": 96, "most_packs_opened": 0, "candidates_that_open_something": 0,
            "runtime_present": copy_dir.name.endswith("DRIVE"), "runtime_opened": False}}
    monkeypatch.setattr(part_a, "run_observer", fake)
    monkeypatch.setattr(part_a, "tool_bin", lambda work: {"tool": tmp_path / "tool.dll"})
    ns = argparse.Namespace
    observe = lambda fp=tmp_path / "fp.txt": part_a.observe(ns(copies=copies, stick_context=fp, out=obs))
    score = lambda: part_a.score(ns(observations=obs, work=work, truth=work / "truth.json", carrier=None))
    return part_a, work, obs, calls, observe, score


def test_part_a_six_separate_observer_calls_and_only_stick_gets_the_fingerprint(tmp_path, monkeypatch):
    part_a, work, obs, calls, observe, score = pa_setup(tmp_path, monkeypatch)
    observe()
    fp = "AB" * 28
    assert calls == [("before-PACKS", None), ("before-DRIVE", None), ("before-DRIVE", fp),
                     ("after-PACKS", None), ("after-DRIVE", None), ("after-DRIVE", fp)]
    report = score()
    assert report["passed"] and report["reasons"] == []                      # the full positive control
    saved = (obs / "observations.json").read_text()
    assert fp not in saved and fp.lower() not in saved and json.loads(saved)["stick_context_sha256"]


def test_part_a_observe_refuses_without_a_fingerprint(tmp_path, monkeypatch):
    part_a, work, obs, calls, observe, score = pa_setup(tmp_path, monkeypatch)
    with pytest.raises(SystemExit):
        observe(tmp_path / "missing.txt")
    assert calls == []


@pytest.mark.parametrize("damage", ["missing row", "double row", "failed call", "fingerprint on DRIVE", "pack opened",
                                    "runtime opened", "only 95 packs"])
def test_part_a_score_fails_on_incomplete_or_wrong_observations(tmp_path, monkeypatch, damage):
    part_a, work, obs, calls, observe, score = pa_setup(tmp_path, monkeypatch)
    observe()
    data = json.loads((obs / "observations.json").read_text())
    rows = data["rows"]
    if damage == "missing row":
        rows.pop(2)
    elif damage == "double row":
        rows.append(dict(rows[0]))
    elif damage == "failed call":
        rows[4].update(exit_code=1, result=None, stderr="boom")
    elif damage == "fingerprint on DRIVE":
        rows[1]["fingerprint_given"] = True
    elif damage == "pack opened":
        rows[5]["result"]["most_packs_opened"] = 96
    elif damage == "runtime opened":
        rows[2]["result"]["runtime_opened"] = True
    elif damage == "only 95 packs":
        rows[0]["result"]["packs"] = 95
    (obs / "observations.json").write_text(json.dumps(data))
    report = score()
    assert report["passed"] is False and report["reasons"]
    assert part_a.main(["score", "--observations", str(obs), "--work", str(work), "--truth", str(work / "truth.json")]) == 1


@pytest.mark.parametrize("damage", ["missing", "refused", "wrong field", "wrong value", "one share", "two releases",
                                    "other recipient"])
def test_part_a_score_fails_without_a_valid_release(tmp_path, monkeypatch, damage):
    part_a, work, obs, calls, observe, score = pa_setup(tmp_path, monkeypatch)
    observe()
    path = work / "release.json"
    rel = json.loads(path.read_text())
    if damage == "missing":
        path.unlink()
    else:
        if damage == "refused":
            rel["approval"].update(accepted=False, reason="fido2: invalid signature")
        elif damage == "wrong field":
            rel["release"]["field"] = "amount"
        elif damage == "wrong value":
            rel["value"] = "PENDING"
        elif damage == "one share":
            rel["release"]["shares"] = 1
        elif damage == "two releases":
            rel["audit_lookups"].append(dict(rel["audit_lookups"][0], field="amount"))
        elif damage == "other recipient":
            rel["registered_recipient_A_sha256"] = "e" * 64
        path.write_text(json.dumps(rel))
    report = score()
    assert report["passed"] is False and report["reasons"]


def test_part_a_score_fails_when_the_observer_call_fails(tmp_path, monkeypatch):
    part_a, work, obs, calls, observe, score = pa_setup(
        tmp_path, monkeypatch, observer=lambda copy_dir, cand: {"exit_code": 2, "result": None, "stderr": "crash"})
    observe()
    report = score()
    assert report["passed"] is False and sum("observer call failed" in r for r in report["reasons"]) == 6


def test_unit_release_opens_only_the_approved_pack(tmp_path):
    """docs/UNIT_RELEASE_PROTOCOL.md end to end with a software approver: all seven expectations."""
    if shutil.which("dotnet") is None:
        pytest.skip("needs the .NET 8 SDK")
    from experiments.product_key import unit_release
    out = tmp_path / "run"
    out.mkdir()
    report = unit_release.experiment(out)
    assert report["passed"], report["expectations"]
    assert report["situations"]["U2"]["packs_opened"] == 1 and report["situations"]["U6"]["both_roles_control"] == 96
    text = (json.dumps(report, default=str))
    assert "shares_raw" not in text and '"context"' not in text                  # no secret in the report


def test_part_a_finish_order_and_cleanup(tmp_path, monkeypatch):
    """finish: fingerprint while the stick is attached, waits until the stick is gone and no key is confirmed, then the
    six observations with the fingerprint only for STICK, removes the fingerprint file, scores and records it all."""
    part_a, work, obs, calls, observe, score = pa_setup(tmp_path, monkeypatch)
    import argparse
    import subprocess as sp
    carrier = tmp_path / "J"
    (carrier / "start").mkdir(parents=True)
    (carrier / "start" / "vsec-keys.json").write_text("{}")
    (work / "listing-after.json").write_text(json.dumps(part_a.listing(carrier)))
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "local"))
    (tmp_path / "local").mkdir()
    monkeypatch.setattr(part_a.acc, "git", lambda *args: "" if args[0] == "status" else "f" * 40)
    seen = {}
    def fake_run(cmd, **kw):
        if cmd[:2] == ["dotnet", "run"]:
            seen["carrier_present_at_fingerprint"] = carrier.exists()
            __import__("pathlib").Path(cmd[-1]).write_text("CD" * 28)
            seen["context_file"] = __import__("pathlib").Path(cmd[-1])
        return sp.CompletedProcess(cmd, 0, "", "")
    monkeypatch.setattr(part_a.subprocess, "run", fake_run)
    answers = iter(["", "GEEN"])
    def fake_input(prompt=""):
        shutil.rmtree(carrier, ignore_errors=True)          # the user pulls the stick out
        return next(answers)
    monkeypatch.setattr("builtins.input", fake_input)
    result = part_a.finish(argparse.Namespace(carrier=carrier, work=work, truth=work / "truth.json",
                                              mother_core=tmp_path / "Mother.Core.csproj"))
    assert result["passed"] and seen["carrier_present_at_fingerprint"]
    assert [c[1] is not None for c in calls] == [False, False, True, False, False, True]
    assert not seen["context_file"].exists()
    record = json.loads((work / "finish.json").read_text())
    assert record["score_passed"] and record["exit_code"] == 0 and record["fingerprint_file_removed"]
    assert record["stick_absent_during_observation"] and record["keys_removed_confirmed_by_user"]
    assert record["stick_files_equal_listing_after"]
    assert "CD" * 28 not in (work / "finish.json").read_text() and "CD" * 28 not in (work / "obs" / "observations.json").read_text()
