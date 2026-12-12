"""Compile the measured WPF Vault control, with an opt-in E45 Sync handler."""
import hashlib
import shutil
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
SOURCE_SHA = "3e669fdf4ea3fb3cd7185d6c095bc88d9611476c7c4d0a268c4c37008467378f"


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build(consumer_ui, output):
    output.mkdir(parents=True)
    source = consumer_ui / "ConsumerVaultControl.cs"
    if digest(source) != SOURCE_SHA:
        raise ValueError("Onbekende versie van ConsumerVaultControl.cs.")
    code = source.read_text(encoding="utf-8-sig")
    for old, new in [
        ("public sealed class ConsumerVaultControl", "public sealed partial class ConsumerVaultControl"),
        ("private void SyncVisibleVaultFolder()\n    {", "private void SyncVisibleVaultFolder()\n    {\n        if (_invoiceSync != null) { _invoiceSync(); return; }"),
        ("private void RefreshVisibleVaultFromFolder()\n    {", "private void RefreshVisibleVaultFromFolder()\n    {\n        if (_invoiceSync != null) { SyncVisibleVaultFolder(); return; }"),
    ]:
        if code.count(old) != 1:
            raise ValueError("De aansluiting op de Vault-bron is niet eenduidig.")
        code = code.replace(old, new)
    patched = output / source.name
    patched.write_text(code, encoding="utf-8")
    for name in ["ConsumerHelpDocument.cs","ConsumerAppLocalizer.cs","IConsumerLocalizedControl.cs","VsecLanguage.cs"]:
        shutil.copyfile(consumer_ui / name, output / name)
    runtime = consumer_ui / "bin/Debug/net8.0-windows/Vsec.Runtime.Core.dll"
    shutil.copyfile(runtime, output / runtime.name)
    for name in ["VaultWindow.cs", "InvoiceSync.cs", "VaultFolder.csproj"]:
        shutil.copyfile(HERE / name, output / name)
    result = subprocess.run(["dotnet", "build", "VaultFolder.csproj", "-c", "Release", "--nologo", "-v:q"],
                            cwd=output, text=True, capture_output=True, timeout=180)
    (output / "build.log").write_text(result.stdout + result.stderr, encoding="utf-8")
    if result.returncode:
        raise RuntimeError(f"Vault-build mislukt. Zie {output / 'build.log'}")
    assembly = output / "bin/Release/net8.0-windows/VaultFolder.dll"
    return assembly, {"original_control": SOURCE_SHA, "patched_control": digest(patched),
                      "assembly": digest(assembly), "runtime_reference": digest(runtime),
                      "build_inputs": {p.name: digest(p) for p in output.iterdir() if p.suffix in (".cs",".csproj")}}
