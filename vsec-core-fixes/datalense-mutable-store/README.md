# DataLense: sealed, fixed-length manifest for the mutable store

**Emil Husstege**

The same repair as `../datalense-sealed-manifest/` (E39) and `../datalense-fixed-manifest-length/` (E40), for `VsecMutableTextStore.cs`, measured in E41 (EVIDENCE.md). `vsec-core-snapshot/` stays unchanged.

**The problem.** Each mutable store (access-budget log, customer mutation layer, MicroLlem audit) kept a readable `vsecmedia-manifest.json` with the store name, the exact length of the log and SHA-256 digests of its clear text. A copy of the storage showed which store it was, how much had been logged, whether and how much it grew between two copies, and confirmed guessed content.

**Step 1, `step1-sealed/`.** The manifest is written sealed as `vsecmedia-manifest.blob` under the store's hardware context, as UTF-8 without a byte-order mark, atomically through a temporary file; a readable manifest of an earlier version is removed once the sealed one is in place. Reading tries the sealed manifest, then an older readable one, then the legacy `.jsonl` file.

**Step 2, `step2-fixed-length/`.** Before sealing, the manifest JSON is padded with spaces to 2,048 bytes (or the next multiple), so its length does not tell the stores apart.

**Patches.** `step1-sealed.patch` (against the snapshot), `step2-fixed-length.patch` (on top of step 1), `mutable-store-cumulative.patch` (both, against the snapshot).

**Check in the real app.** `DataLenseLabPacks.LabHardwareContextHex` is not in the snapshot. If it is a fixed value in the source code, sealing protects nothing against anyone who has the code; it must be a secret per installation.

**Not covered.** The folder name `vsec_mutable_<store>` stays readable; file timestamps and the blob name, which changes on every write, show that a store was written; logs above 256 KiB are not padded, so their blob size shows their length; a legacy `.jsonl` file is clear text and is not removed.
