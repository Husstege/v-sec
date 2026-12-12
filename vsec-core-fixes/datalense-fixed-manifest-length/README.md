# DataLense: fixed length of the sealed manifest

**Emil Husstege**

Second step after `../datalense-sealed-manifest/` (E39), measured in E40 (EVIDENCE.md). `vsec-core-snapshot/` stays unchanged.

**The problem.** With the manifest sealed, its length still differed by field type: 1,130 bytes for an iban pack against 1,132 for status and amount, so a copy of the store pointed out the iban packs.

**The change.** Before sealing, the writer pads the manifest JSON with spaces (valid after the JSON object) to 2,048 bytes, or to the next multiple of 2,048 for a longer manifest. The reader is unchanged.

**Files.** `fixed-manifest-length.patch` (on top of the E39 writer), `datalense-cumulative.patch` (both steps, against `vsec-core-snapshot/VSEC-DATALENCE/`), and the patched files.

**Not covered.** Timestamps, creation order, disk layout and access patterns; a manifest above 2,048 bytes (a very long source name) falls into a larger class; `VsecMutableTextStore.cs`.
