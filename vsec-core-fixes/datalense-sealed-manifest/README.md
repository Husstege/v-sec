# DataLense: sealed manifest

**Emil Husstege**

Repair for the leak found in E38 and measured in E39 (EVIDENCE.md). `vsec-core-snapshot/` stays unchanged; apply this patch to the original VSEC Core.

**The problem.** `VsecIndexPackWriter` wrote `vsecmedia-manifest.json` in clear. It names the source file (invoice and field) and holds two SHA-256 digests of the clear content: `original_sha256` of the CSV and `chunks[0].plain_sha256` of the padded payload. For a field with few possible values (a status, an amount) anyone with a copy of the store can recover the value by hashing guesses. The file was also written with a UTF-8 byte-order mark that `VsecIndexPackReader` refuses.

**The repair.**
- The writer serialises the same manifest as UTF-8 without a byte-order mark and writes it sealed as `vsecmedia-manifest.blob`, with the existing `VsecChunkCrypto.EncryptSinglePayload` under the pack's hardware context. No readable manifest is written.
- A pack counts as existing with either `vsecmedia-manifest.blob` or an older `vsecmedia-manifest.json` (`VsecIndexPackWriter.PackExists`, also used in `VsecInvoiceDetailMaterializer`).
- The reader is unchanged: it already reads a sealed manifest, with the context from `VSEC_DATALENSE_HARDWARE_CONTEXT_HEX` or `<drive>/VSEC/hardware_context.hex`. Make sure the app provides the context in one of these two places.

**Files.** `datalense-sealed-manifest.patch` (against `vsec-core-snapshot/VSEC-DATALENCE/`), and the two patched files.

**Not repaired here.** `VsecMutableTextStore.cs` writes the same kind of readable manifest with `original_sha256`; it needs the same change in its own reader and writer. Packs written earlier keep their readable manifest until they are rewritten. The length of the sealed manifest still differs by a few bytes between fields.
