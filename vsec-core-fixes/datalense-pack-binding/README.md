# DataLense: pack bound to its folder

**Emil Husstege**

Third step after `../datalense-sealed-manifest/` (E39), `../datalense-fixed-manifest-length/` (E40) and `../datalense-mutable-store/` (E41): the repair A6 of `docs/REVIEW_REPAIRS_PROTOCOL.md`, found by the external review of 9 December 2026. `vsec-core-snapshot/` stays unchanged.

**The problem.** A chunk was not bound to its pack, and the reader preferred an unauthenticated readable manifest over the sealed one. Someone with write access to the storage could swap two packs of the same field type (the status of invoice 427 and 428), or put a readable manifest next to a sealed one, and the reader returned the other invoice's value without an error. Mutable store folders could be swapped the same way.

**The repair.**
- The writer puts the pack id, the name of the final pack folder, into the sealed manifest (`pack_id`).
- The reader refuses a manifest whose pack id differs from the folder it is read from, and a readable manifest next to a sealed one. With `VSEC_DATALENSE_REQUIRE_SEALED=1` it refuses every readable manifest and every manifest without a pack id.
- The mutable store refuses a manifest whose `SourceFileName` is not `<store>.mutable` for the store that is read, and with the same setting a readable manifest.
- The container format is unchanged; the manifest already names the hash of its chunk.

**Patches.** `pack-binding.patch` (writer on top of E40, reader on top of the snapshot, mutable store on top of E41 step 2) and `datalense-cumulative.patch` (all DataLense repairs against the snapshot).

**Limit.** Without `VSEC_DATALENSE_REQUIRE_SEALED=1` (a transition period with older packs), someone with write access can replace a sealed manifest by a readable one that names another pack's chunk, and if they guess the value the reader accepts it. Turn the setting on once all packs are rewritten.
