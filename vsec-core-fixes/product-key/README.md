# Product patch: one YubiKey touch, separate runtime and storage keys

Branch `claude/product-key-patch`, after the protocol `docs/PRODUCT_KEY_PATCH_PROTOCOL.md` (`4c486a2`).

**Measured: EVIDENCE.md E44** (run `20261211T091702Z-0681d5f5`, `results/runs/`): T1 to T9 on the user's Windows pc
with keys A and B, all 22 expectations met; check offline with `python -m experiments.product_key.verify_run
results/runs/20261211T091702Z-0681d5f5/received/run`.
`vsec-core-snapshot/` stays unchanged. The patched files are in `src/`, at their paths in the real tree (`E:\vsec5`);
`product-key.patch` holds the same changes as a diff (`patch -p1` from `E:\vsec5`), made by
`python -m experiments.product_key.make_patch`.

The base is the unchanged snapshot, except `VsecIndexPackReader.cs`, whose base is the pack-binding fix of E42
(`vsec-core-fixes/datalense-pack-binding/`): the product patch builds on the DataLense repairs of E39 to E42. Use the
writer, materializer and mutable store from that folder as well.

## What changes

| File | Change |
|---|---|
| `Vsec.ProductKey/` (new, shared) | `VsecWebAuthn.cs`: WebAuthn with `prf` through `webauthn.dll`. `VsecKeyFile.cs`: `start\vsec-keys.json`, read and write. `ProductKeyOpener.cs`: the starter's one key request. `ProductKeyEnrollment.cs`: registering the keys at provisioning. `ContextHandoff.cs`: the handoff to DataLense. |
| `Vsec.Bootstrapper/Program.cs` | No fingerprint and no context in the log (the old r. 71 is gone). One key request; only the secrets this start needs are unwrapped. `runtime.blob` with `K_rt`; DataLense started as a child with `C_st` on its standard input. `--app runtime` and `--app datalense [-- ...]`. |
| `Vsec.Bootstrapper/RuntimeBlobReader.cs` | The key is `K_rt` itself, no longer `HKDF(fingerprint)`. |
| `Vsec.Bootstrapper/DataLenseLauncher.cs` (new) | Starts DataLense; only non-secret settings in its environment, and an old context variable is removed. |
| `Vsec.Bootstrapper/HardwareContextDetector.cs` | Removed, so the starter no longer needs `Vsec.Runtime.Core` or `System.Management`. |
| `Mother.Core/Services/ProvisionEngine.cs` | Registers keys A and B, writes `start\vsec-keys.json`, `runtime.blob` with `K_rt`, DataLense packs with `C_st`. The start script holds no context and calls `Start.exe --app datalense`. The debug log of the context (old r. 1419–1440) is gone. The context goes to the media tool on its standard input, not on its command line, and is removed from its error message; the packs get a sealed manifest. |
| `Mother.Core/Mother.Core.csproj` | The shared key code. |
| `tools_src/Vsec.MediaChunkPack/Program.cs` | `pack-fast-v12` gets `--hardware-context-stdin` (one hex line on standard input) and `--seal-manifest`. |
| `VSEC-DATALENCE/DataLenseStorageContext.cs` (new) | `C_st` in memory, set once per process. |
| `VSEC-DATALENCE/DataLenseLabPacks.cs` | The context only from `DataLenseStorageContext`. The environment variable, the fingerprint of the stick and the fixed lab value are gone. The dynamic index builder is off, because it put the context on a Python command line. |
| `VSEC-DATALENCE/VsecIndexPackReader.cs` | The sealed manifest opens with the caller's context. Its own lookup (the environment variable, or `<root>\VSEC\hardware_context.hex`) is gone. |
| `VSEC-DATALENCE-SandboxHost/App.xaml.cs` | Both start paths read the handoff first; without it they stop (exit code 3) before any DataLense code runs. |

## Finding: the packs on a stick had a readable manifest

`pack-fast-v12` of `Vsec.MediaChunkPack` writes every DataLense pack the provisioner puts on a stick. Unpatched, it
writes a readable `vsecmedia-manifest.json` next to each pack with the source file name, the exact length, the SHA-256
of the clear content (the leak of E38) and of each chunk, and the SHA-256 of the context as hex. The repairs of E39 to
E42 changed the writer inside the app (`VsecIndexPackWriter`), which these packs never pass through.

With `--seal-manifest`, `pack-fast-v12` writes the manifest the way the repaired writer does: JSON with the pack id
(its folder name), without the context digest, padded with spaces to a multiple of 2,048 bytes, in the same V12
container as the chunks, as `vsecmedia-manifest.blob`; there is no readable manifest. The patched reader opens it with
the handed-off context. The chunk itself is not padded: its size still shows the length of the content, rounded only
by the container. That is left for the size-class experiment (ROADMAP).

Source delivered on 10 December as `VSEC-MediaChunkPack-MotherCore-398280b6.zip` (SHA-256
`8960237c5cec230a8d0db098f1fa7be8453b11950ec68fd424ed2570213c8569`, 27 files, all matching its `SHA256SUMS.txt`). The
two source files of the tool and `Mother.Core.csproj` are in the snapshot unchanged (`Program.cs` `b4ab2e4e…`,
`Vsec.MediaChunkPack.csproj` `7d869132…`, `Mother.Core.csproj` `8c838959…`); the build output in the zip is not.

## Handoff of the storage context (decided)

- **Which process receives it:** only the DataLense process (`Vsec.Apps.DataLense.SandboxHost.exe`) that the starter
  itself starts as a direct child. No other process, the runtime (Master UI) included, receives the storage context.
- **How:** the starter starts that child with a redirected standard input, writes `VSECCTX1` followed by the 28-byte
  context into that pipe and closes it. Nothing goes on the command line, in an environment variable or in a file.
- **The child** reads its standard input once at start, in both start paths (window and headless measurement). It only
  accepts a pipe: on Windows, a console, a file redirected with `< file` or no handle is refused before anything is
  read. It accepts exactly that format; otherwise (wrong marker, too short or too long, timeout) it stops.
- **What this separates:** the YubiKey opens the app for the user. Every release of a field to an agent still goes
  through the broker and both roles with its own approval.

## The key request

- **Relying party:** `keys.vsec.test`. A name under `.test` (RFC 2606) is reserved, so no website can ask the key for
  this prf. A program on the same pc can, with PIN and touch.
- **What the starter does:** one request to all registered keys at once, each with its own salt. Windows shows its
  dialog; the answer says which key it was. PIN and touch are required (flags UP and UV).
- **What the provisioner does:** per key, a registration and then one prf request, while that key is plugged in. A
  later key excludes the earlier ones, so one key cannot be registered twice.
- **Requirement:** Windows WebAuthn API version 6 or later (`bEnablePrf`).

## Tested here (Linux, `tests/test_product_key.py`, 12 tests)

- Python and C# read each other's key files. One prf output opens both secrets; a wrong key, no PIN or a swapped slot
  opens nothing; the file holds neither secret in the clear.
- The enrollment makes four key requests for two keys. The starter unwraps only what it needs and refuses an
  unregistered key and a key without PIN (software keys, as in E43).
- Handoff: only the child that gets a valid handoff has the context. Wrong marker, extra byte or nothing are refused.
- DataLense, with the patched files and the E42 writer: a pack opens with the handed-off context. Without a handoff it
  is refused, also when the old context variable holds the right value; a wrong context opens nothing.
- The C# structures for `webauthn.dll` match python-fido2 2.2.1 (whose Windows client worked in E43) in size and in
  every field offset, for 64-bit Windows.
- A pack as the patched provisioner writes it, through the patched media tool: no readable manifest; nothing in the
  pack names the source, holds the digest of the clear content or the value; the context is not on the command line
  or in the output; the sealed manifest is 2,303 bytes, as in E40. DataLense reads it after the handoff and refuses it
  without one, also with the old context variable set.
- The patch turns its bases into exactly the files in `src/`.
- Also compiled for Windows here: the patched starter (0 warnings), and the patched `App.xaml.cs` against the WPF
  reference assemblies (with stand-ins for the rest of DataLense).

Not tested here: anything with a real key or `webauthn.dll`, the WPF window, `ProvisionEngine.cs` (`Mother.Core` is not
complete in the snapshot), and a carrier. That is the run on the Windows pc.

## The coupling between the app and the broker (T7, T8)

In `experiments/product_key/` (measurement code; the product's key code and the patched reader are used unchanged):

- **`tool/Program.cs`, `ingest`:** the app side. One key request (storage only), then every pack under the lab root is
  read with the storage context; each row (`invoice,field,value`) goes over a pipe to the broker. Nothing is written to
  disk, and the context does not leave that process.
- **`coupling.py`:** the broker and its two roles of E34 with the repairs of E42, unchanged, except that the store
  holds every ingested invoice. `t7()` approves Grok, invoice 427, status, recipient A, and asks for status to A,
  amount, iban, status of invoice 428, and status to a newly registered recipient B. `windows_approver()` does the
  approval with a real key, as in the hardware arm of E34.
- **`tool/Program.cs`, `scan`:** for T8 (and T2): one key request, then every file is searched for `K_rt`, `C_st` and
  the prf output (raw, hex in any case, hex as UTF-16, base64). It prints the hits per file, never a secret, so the
  secrets do not reach Python or a file.

Dry run here with software keys (`tests/test_product_key.py`): the key file of the enrollment; 96 sealed packs written
by the patched media tool with opaque folder names; `ingest` reads 96 of 96 rows after one request and refuses an
unregistered key; then status to A is released with 2 shares and the right value, and amount, iban, status of 428 and
status to B get 0 shares and 0 bytes; `scan` finds none of the three secrets in what the agent received or in the
broker's audit log, and does find them in a control file.

## The acceptance run (T1 to T9)

`experiments/product_key/acceptance.py` (Windows: `Start-Productproef.cmd`), with the deviations fixed beforehand in
the protocol (addendum of 11 December). It provisions an empty test stick with the provisioner's shared code, then runs
T1 to T9 with keys A and B; the secrets stay inside the measurement tool. `--soft` is a dry run here with software
keys and a simulated stick: 13 of 13 expectations that need no Windows pass (`tests/test_product_key.py`).

### Building on Windows (before the run)

1. Make a work copy of `E:\vsec5`; the original stays as it is.
2. Copy the files of `vsec-core-fixes/product-key/src/` over the work copy (the paths match the tree), and from
   `vsec-core-fixes/datalense-pack-binding/` `VsecIndexPackWriter.cs`, `VsecInvoiceDetailMaterializer.cs` and
   `VsecMutableTextStore.cs` into `VSEC_APPS\VSEC-DATALENCE`. Delete `Vsec.Bootstrapper\HardwareContextDetector.cs`.
   (`product-key.patch` holds the same changes; its base for `VsecIndexPackReader.cs` is the pack-binding fix.)
3. Publish the starter: `dotnet publish Mother_ui3_v3_H1D\src\Vsec.Bootstrapper -c Release -o <start-dir>`
   (self-contained single file, as its project file says).
4. Publish DataLense: `dotnet publish VSEC_APPS\VSEC-DATALENCE-SandboxHost -c Release -r win-x64 --self-contained -o <app-dir>`.
5. Optional, for T2 and T3: the old fingerprint of the test stick, with the unpatched code:
   `ProvisionEngine.ComputeHardwareContextHexForCarrier("X:\\")`.

### Running

```powershell
cd T:\vsec-public
git pull
.\Start-Productproef.cmd --check --carrier X:\ --start-dir <start-dir> --datalense-app <app-dir>
.\Start-Productproef.cmd --carrier X:\ --start-dir <start-dir> --datalense-app <app-dir> --out T:\product-key-metingen --old-fingerprint <hex>
```

About seventeen key requests; the script says each time which key goes in. Output per run in `--out`, failed runs kept.

## Outside this patch (limits)

- **Other apps:** Screener (`data.blob`, 4K media), Notary (`note.blob`), the vault and `vsec.blob` still use the
  fingerprint of the stick. The protocol covers `runtime.blob` and DataLense only. The Screener 4K media are also
  written by `pack-fast-v12`, still with a readable manifest.
- **Other commands of the media tool** (`pack-v12`, `pack-blob-v12`) still write a readable manifest; the provisioner
  does not use them for DataLense.
- **Index copy:** `CopyDataLenseDemoIndexes` copies index files to the stick. What they contain was not checked.
- **Developer lab:** DataLense without the starter no longer opens the lab packs under `C:\vsec5` (the fixed lab value
  is gone). A developer runs DataLense through a carrier with a key file, or the lab packs are rewritten.
- **The runtime during a session:** it is still unpacked unencrypted to `%TEMP%\VSEC\runtime-*`. T9 records what
  remains afterwards.
