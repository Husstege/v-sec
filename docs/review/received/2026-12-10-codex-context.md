# Source finding by Codex, 10 December 2026: where the DataLense hardware context comes from

Reported by Codex from the original Windows source on the user's machine (`E:\vsec5`), which is **not in this repository and not checked here**. Codex did not examine a physical drive, show a context value or decrypt anything.

- `VSEC_APPS/VSEC-DATALENCE/DataLenseLabPacks.cs` (around line 216): the context is taken first from the process environment; otherwise derived from the drive; with an explicitly set drive the app stops if that fails; **in lab mode it can fall back to a fixed value in the source code**.
- `Mother_ui3_v3_H1D/src/Mother.Core/Services/ProvisionEngine.cs` (around lines 416, 1005, 1017, 1570): the provisioner derives the 28-byte context from Windows information about the USB drive and **writes it in clear into `start\DataLense-VSEC-only.cmd` on the same drive**, so that the app receives it as an environment variable at start.
- `VSEC_APPS/VSEC-DATALENCE/VsecIndexPackReader.cs` (around line 771): the reader uses the context with the container's salt in the key derivation, so the context protects the content.

**Consequence for the register (if the finding holds).** E39 to E42 measured a copy of the packs without the context. A copy of a whole provisioned drive includes the start script and therefore the context; then the sealed manifests and the chunks open without the original drive and without a YubiKey. The approval with a hardware key (E34) gates the release of key shares in the broker; whether reading DataLense packs requires it is a separate question, and by this finding it does not.

**Next.** Put `DataLenseLabPacks.cs` and the relevant part of `ProvisionEngine.cs` into the snapshot so that the finding can be checked here; then a comparison with the same synthetic invoice and build: a copy of the packs only against a copy of the whole provisioned drive, before and after one status release.
