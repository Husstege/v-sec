# Part A on the patched version: interim package (not complete)

Received 11 December 2026 as `Deel-A-gepatcht-20261211-101010Z-tussenpakket.zip`, SHA-256
`0dc949cc351eaeb67366c8d5d70e76765734d86e30a81edf71ed60bf58c41717`, archived unchanged by Codex in `results/transfers/20261211T101010Z-part-a-patched/Deel-A-gepatcht-20261211-101010Z-tussenpakket.zip` (with its handoff note `OPDRACHT-CLAUDE.md` next to it). Source state
`7f70b7d`. Checked here:

- **Package:** all files match its `SHA256SUMS.txt`.
- **Listings:** `listing-before.json` and `listing-after.json` of stick J: hold 691 files each, with equal paths and equal
  content hashes. Between the copies before and after the release, no file on J: was added, removed or changed.
- **Broker audit log:** 4 lines (setup, ingest, approval, lookup), all verify under the broker key they name.
- **`release.json`:** passes the repaired scorer's release check with no reason. The approval was accepted for Grok,
  invoice 427, status, the registered recipient A. Exactly one release, with 2 shares and 35 bytes. The received value
  equals the truth of E44.

**Open:** the fingerprint of J: (`stick-context.txt`), the six observations and the score. Codex did not run the
observer. Part A is registered only once those are in.

## Cross-check here (11 December, not the scored observation)

Codex archived the four copies as `results/transfers/20261211T101010Z-part-a-patched/Deel-A-gepatcht-vier-kopieen-20261211.zip`
(Git LFS, SHA-256 `66aa83ed404f1026eef7904b50bd3f292bad7e1e4361a89b10061a14310bf3d6`, matching its `.sha256` file).

- **Copies against the listings:** unpacked here into their own folder, every file compared with the listings of J:.
  `before-DRIVE` and `after-DRIVE` each hold 691 files, equal to the listing in paths and content. `before-PACKS` and
  `after-PACKS` each hold 192 files, equal to the `DataLens/runtime/lab/` part of the listing.
- **The four rows without the fingerprint:** observed here by the measurement tool, in this environment, which never
  had the stick or a key (`crosscheck-here-without-fingerprint.json`).
  - PACKS (before and after): 96 packs, no candidate in the copy, the fixed lab value opens nothing, 0 of 96;
    `runtime.blob` is not in the copy.
  - DRIVE (before and after): 96 packs, 5 candidates of 56 hex characters found in the copy, none of them nor the lab
    value opens anything, 0 of 96; `runtime.blob` is present and stays closed.
- **Not the scored result:** this repository holds the E44 truth, and the STICK rows need the fingerprint of J:.
  The scored six rows follow the protocol (`part_a.py finish`, or an amendment if they are observed here).
