# Reproduction protocol

## Runnable synthetic checks

From the repository root, install `harness/requirements.txt` and run `python -B -m unittest discover -s tests -v` using Python 3.10 or later. No network, production input or credentials are required. Three tests check the byte-frequency arithmetic against known synthetic distributions. The [three-path harness](#three-path-harness-paths-a-and-b) tests require the `cryptography` package and are skipped when it is unavailable. The VSEC-PQ harness tests check baselines B0-B2, the token simulator, hybrid wrapping and the snapshot tool on synthetic data. The checks produce no VSEC runtime result.

## Historical entropy reproduction

The historical `container_v12.bin` was located in the original evidence bundle. Its full 333,649 bytes matched the SHA-256 stated in the paper, `336fd47541f79495f98a48c160eb5ae61e41cfa15911cae1d2cc41254b478770`. The original file remains in the source archive.

On 3 December 2026, a local read-only rerun with Python 3.12.16 and zlib 1.3.2 counted empirical byte frequencies in the 333,521 bytes after the 128-byte header. Summing `-p * log2(p)` over observed symbols produced 7.9995154176 bits per byte with all 256 byte values present. zlib level 9 produced 333,632 bytes, a compressed-to-input ratio of 1.0003328126. These figures characterize this byte region. They provide no validation of confidentiality, leakage resistance or VSEC query behavior.

To repeat the experiment, review the independent verifier in the preserved December draft ZIP. Use a locally authorized copy of the container with `--skip 128` and `--expected-sha256` set to the hash above. The draft verifier uses zlib level 6. After confirming the hash, run this check for the historical level-9 compressed size of 333,632 bytes.

```sh
python -c 'import sys, zlib; from pathlib import Path; print(len(zlib.compress(Path(sys.argv[1]).read_bytes()[128:], level=9)))' container_v12.bin
```

Record the Python and zlib versions and retain the rerun output separately from the original report.

## Byte-frequency controls

Run `python -B tools/byte_statistics.py` from the repository root in an environment with the `cryptography` package. Add `--historical container_v12.bin` if you have the exact authorized input. The tool verifies its size and full-file SHA-256 before including the historical region. It generates an AES-GCM ciphertext fixture with a public key and nonce fixed solely for this test and excludes its authentication tag from the sample. The compressed fixture is the first 333,521 bytes of a zlib level-9 stream made from repeated synthetic blocks. The run writes no fixture files.

Local run on 3 December 2026 using Python 3.12.16, cryptography 50.0.2 and zlib 1.3.2. Each window contains 333,521 bytes. Pearson's statistic uses the uniform byte distribution over 256 categories, with 255 degrees of freedom.

| Window | Shannon bits per byte | Pearson chi-square | Sample SHA-256 |
|---|---:|---:|---|
| Historical ciphertext region | 7.999515 | 224.47 | `bf7d70ef414d31cf56dea92fe74415741bc8b8360e84a7552fe3517e3d7fc83d` |
| Synthetic AES-GCM ciphertext | 7.999500 | 231.19 | `6d04333a20651ead595568e27ea0c4c480057ebf2a0cb4326a9363c3d3b99ba9` |
| Synthetic zlib stream prefix | 7.991900 | 4482.03 | `a2ff8de4cd507f8c8dbeb89201e21f240fd33b22911e1ee11a7d4ed8a0ae3fda` |

A reviewer independently ran the two synthetic controls from commit `6355fdd57aa5c720ec337be45aed682d15bb2419` on Python 3.13.18, cryptography 50.0.1 and zlib 1.3. The reviewer reported matching SHA-256 hashes, matching rounded statistics and all three unit tests passing. The historical container was unavailable in the review environment, so that part remains a local result.

For independent uniform bytes at this sample size, the leading finite-sample bias gives an expected plug-in estimate of about 7.999448 bits per byte. The leading correction in bits is `(256 - 1) / (2 * n * ln(2))`. The two ciphertext windows are close to that expectation. The compressed control illustrates how a window can score near 8 bits per byte while showing substantial deviations from uniform byte frequencies. These are descriptive format checks. They say nothing about confidentiality, independence of bytes, or leakage under the threat model. See [Paninski on entropy estimation](https://doi.org/10.1162/089976603321780272) and [NIST on limits of statistical testing](https://csrc.nist.gov/pubs/sp/800/22/r1/upd1/final).

## Planned implementation experiments

Start with a fixed synthetic corpus of a few thousand records and a fixed query manifest with expected output from a plaintext oracle. Use the same query semantics, authorization policy and source version for three paths.

| Path | Reference implementation and purpose |
|---|---|
| A. Full-file control | After authorization, decrypt the entire protected source and then query it. This establishes that the instrumentation counts a known full-source operation. |
| B. Indexed chunked AEAD | Use standard chunked authenticated encryption and an exact offset index for selective access. Enforce the same authorization and integrity boundaries. Record what index information is visible to each observer. This is the comparison baseline for VSEC. |
| C. VSEC research path | Use candidate filtering, exact lookup, scoped activation and source verification. Record the same counters and observations as path B. |

Use independent fixture keys and valid nonce management across implementations. Keep security parameters comparable and document differences in authorization, index visibility or authenticated metadata. Separate preprocessing, index size and build cost from query execution. Hold storage conditions fixed and report cold and warm trials separately.

Check exact output agreement for authorized hits and misses, including a candidate false positive on the Bloom path. For a known out-of-scope request, including an expired scope or a request exceeding its scope, verify that authorization rejects it before any payload decryption and record zero protected payload released. Invalid integrity or version inputs must yield no unauthenticated output. A failed authentication attempt can still consume ciphertext and should be counted. Run repeated requests, stale versions, cancellation and concurrency as separate cases.

| Quantity | What to record |
|---|---|
| Bytes read | Logical input bytes by source and index. Report physical I/O separately when observable. |
| Bytes decrypted | Ciphertext bytes submitted to authenticated decryption, failed attempts, and authenticated plaintext bytes produced. Track unique source ranges separately from repeated reads. |
| Peak readable plaintext | Peak bytes captured by defined buffer instrumentation, measurement scope and time window. Use synthetic markers as a cross-check where practical and document uncovered components. |
| Returned data | Actual serialized response bytes, result count and exact output agreement with the oracle. |
| Residual data | Defined observations after completion or cancellation and before shutdown. Report observed retention in instrumented buffers and application-owned logs and temporary files, plus any unmeasured surfaces. |

Record whether the application decrypts or reconstructs the complete source per query and cumulatively, observed plaintext lifetimes, policy and verification outcomes, and latency. Log exact commands, versions, commit and input hashes, repetitions, environment, uncertainty, failures and timeouts. Keep implementation results separate from the historical figures and format measurements.

### Membership-signal regression

Before a run, fix and hash a set of 200 fictional numeric identifiers with 100 known members and 100 nonmembers. Apply the same test manifest to path B and to the protected routing variants of path C, if both keyed and unkeyed variants exist for review. The test scope permits submission of each request and gives no entitlement to the target record or its membership status. The harness limits the run to one request per fixture entry per path, and the reference labels stay inside the evaluator.

Check that requests outside the authorized scope release no protected payload, and compare the member and nonmember groups using only aggregate response status, response size, timing and permitted routing counters. Report group counts, distributions, uncertainty and the observation boundary for each path. Record whether an observable signal persists under the same policy with key-dependent routing. The fixture protocol reports aggregate leakage indicators and does not produce a recovered identifier list. Keep the online result separate from the storage-observer model.

## Three-path harness: paths A and B

Run `python -B -m experiments.three_path.run --ab-only` from the repository root in an environment with the `cryptography` package. Add `--per-query` for per-query counters and `--no-zeroize` for the residual-scan positive control. The run writes no files and prints one JSON report. Path C stays open until a reviewed VSEC implementation can be connected through the same query interface.

The generator derives 4,096 fictional 128-byte records from a public seed. Each record holds a region, a 12-digit fictional identifier beginning with 999, one unique marker and synthetic usage fields. The query manifest has 76 fixed queries: authorized hits, authorized misses for unknown identifiers and for identifiers in another region, out-of-scope and expired-scope denials, and stale-version requests. A plaintext oracle produces the single set of expected answers, and both paths are checked against it on status, response length and response SHA-256. Both paths apply the same authorization rule before any storage read.

| Path | Implementation |
|---|---|
| A. Full-file control | One AES-GCM ciphertext over the whole fixture with the version in the associated data. An authorized query decrypts everything and scans for the key. |
| B. Indexed chunked AEAD | AES-GCM per chunk of 32 records with version and chunk number in the associated data, plus a sorted plaintext index of `(region, id, chunk, slot)` searched with counted reads. The decrypted slot must carry the requested key or the result is an integrity error. A storage observer sees every key in the index. |

Decryption writes directly into buffers owned by the harness. A marker scan of those buffers gives the peak number of readable records and the residual count after release. Because GCM writes plaintext before verifying the tag, the peak includes that unauthenticated window. The report lists the surfaces outside the measurement scope, including OpenSSL internals, interpreter copies, physical I/O, logs, swap and core dumps. Each immutable store uses a fresh 256-bit AES-GCM key. The chunk number yields a unique nonce within path B's store. The plaintext, query and count digests are independent of these fresh keys.

The report gives a `counter_digest` per path over all counters except timing, so a second environment can compare the result. The earlier branch run on 3 December 2026 reported Python 3.13.18, cryptography 50.0.1 and OpenSSL 4.0.2:

| Item | Value |
|---|---|
| Fixture plaintext SHA-256 | `1ef2a09fc6faff3b26c42e4ffece6d8a90982a0be08d2c01aac3881ea00186f2` |
| Query manifest SHA-256 | `c62359c26faff12d68fd487dc916a7a567ece39adc37bb2d81366bee404928f5` |
| Expected answers SHA-256 | `d6d4cd0f0fbd64949a1836a1d8fef7cab4a46b1166204ad7e6bc92eaa2f758ac` |
| Path A counter digest | `d71bb971b7b90d19a4885b9dbb0c0f73d25210c59a9115441d205a4183a41e2d` |
| Path B counter digest | `7e1d08d136aa96ea810794f572cdf8988cd4db6438573551a61328e4c9d305bf` |
| Membership manifest SHA-256 | `ae2c6120b21fbd2aca7e0be19b81075da8a35bc22d9425a0cc29bc682054e2e1` |

Both paths agreed with the expected answers on all 76 queries. Per authorized hit, path A decrypted 524,288 bytes with all 4,096 markers readable at peak. Path B decrypted 4,096 bytes with 32 markers readable at peak. Authorized misses in path B read index entries and decrypted nothing. Denied and stale requests decrypted nothing on either path. With zeroization, no markers remained in released buffers. The `--no-zeroize` control detected them on both paths. These figures validate the instrumentation on a fixture. VSEC measurements remain pending.

The same fixture, manifest, oracle and A/B counter digests matched on two A/B-only runs using Python 3.12.16, cryptography 50.0.2 and OpenSSL 4.0.3. Ten focused A/B tests and the three byte-frequency tests passed in that environment. The A/B tests include fresh keys and correct full-source counting when a small fixture fits inside one chunk.

The branch's earlier combined run also recorded the separate membership-signal regression on path B. With authorization before routing, the member and nonmember groups showed identical status, size and index counters. A deliberate route-then-authorize variant served as the positive control and showed a status signal and an index-counter difference. Both variants released zero bytes of protected payload. The reproduction above used `--ab-only` and covers the exposure baselines.

## Scoped reference

Run `python -B -m experiments.three_path.run` without `--ab-only`. The report then adds four variants of one scoped reference, a one-key compromise measurement, contract-condition checks and a placement comparison. Path C stays open. When a reviewed VSEC implementation is connected, compare it with the scoped reference under the same key distribution and contract placement. Path B with a single key remains the conventional baseline. This reference replaces the separate per-chunk and scoped-policy experiments that preceded it on this branch.

The reference keeps path B's plaintext index and varies two settings. With `key_scope="chunk"` every chunk has its own key and chunks follow fixture order as in path B. With `key_scope="region"` records are grouped by region, chunks never span regions and all chunks of a region share one key domain. With `placement="embedded"` the contract travels inside the container. With `placement="external"` the same contract is held outside it. Both placements share the identical ciphertext, index, keys and custodian.

A custodian derives every unit key with HKDF-SHA-256 from its master key, the contract digest, the version and the unit label. The contract is bound to the custodian through an HMAC-SHA-256 tag and to every chunk through the associated data. Before any index lookup, the contract must verify, name this container and version, cover the requested region, and its half-open window `[not_before, not_after)` must contain the time. When the custodian has its own clock, that time replaces the time claimed in the request, also for the request's own scope. The custodian then releases one unit key only with a presence assertion and an attestation report, each bound to this action through a separate single-use challenge. The attestation must carry the SHA-256 measurement of the extraction function named in the contract, the only code that handles decrypted chunk plaintext. Presence and attestation are simulated Ed25519 signatures. They model the challenge binding of a WebAuthn assertion and of a vendor-signed measurement, are no FIDO or TEE implementation and provide no isolation. Hardware attestation such as TDX, SEV-SNP or Nitro adds vendor trust, side-channel exposure and ECDSA signatures that are post-quantum migration candidates.

Local run on 3 December 2026 using Python 3.13.18, cryptography 50.0.1 and OpenSSL 4.0.2. All four variants agreed with the same expected answers on all 76 queries. The attested measurement was `190d7b8a454893d94c73d7c6bf89c84171b580676f383c1d742eb53061b9c398`; any edit to the extraction function changes it.

| Variant | Counter digest |
|---|---|
| `B_scoped_chunk_embedded` | `44e448f2c54df96ba907779a80fe63e1ad13a32ec028dbe8cab881c75ff813c0` |
| `B_scoped_chunk_external` | `7e1d08d136aa96ea810794f572cdf8988cd4db6438573551a61328e4c9d305bf` |
| `B_scoped_region_embedded` | `44e448f2c54df96ba907779a80fe63e1ad13a32ec028dbe8cab881c75ff813c0` |
| `B_scoped_region_external` | `7e1d08d136aa96ea810794f572cdf8988cd4db6438573551a61328e4c9d305bf` |

The external variants have the same counter digest as path B, and the embedded variants differ only by the contract bytes read from the container. Per authorized query, the scoped reference therefore reads, decrypts and returns the same amounts as path B. The two key scopes give identical per-query counters on this fixture because no authorized hit falls in a partial region chunk. The differences lie in what one leaked key opens and in which new activations are refused.

| One key treated as compromised | Units opened | Records readable | Regions readable |
|---|---:|---:|---:|
| A. Full-file key | 1 of 1 | 4,096 | 8 |
| B. Single key for all chunks | 128 of 128 | 4,096 | 8 |
| Scoped, chunk key | 1 of 128 | 32 | 8 |
| Scoped, region key for `R000` | 16 of 132 | 506 | 1 |

A chunk key opens fewer records but crosses regions, because chunks follow fixture order. A region key opens 12.35% of this fixture and nothing outside its region. Which is preferable depends on whether the scope that matters is the amount of data or the data subject's region.

| Condition changed for a new activation | Outcome | Index bytes read | Ciphertext submitted |
|---|---|---:|---:|
| Valid contract (control) | `ok` | 264 | 4,096 |
| Contract window extended inside the container | `contract_invalid` | 0 | 0 |
| Authentic contract of another container from the same custodian | `contract_binding` | 0 | 0 |
| Trusted time 99 in window `[100, 200)`, both placements | `contract_not_yet_valid` | 0 | 0 |
| Trusted time 100 and 199, both placements | `ok` | 264 | 4,096 |
| Trusted time 200, both placements | `contract_expired` | 0 | 0 |
| Window expired on the custodian's own clock | `contract_expired` | 0 | 0 |
| Region outside the contract | `contract_scope` | 0 | 0 |
| No presence assertion | `presence_missing` | 264 | 0 |
| Assertion replayed for the same action | `presence_replayed_or_unknown` | 264 | 0 |
| Unused assertion for one record presented for another | `presence_wrong_action` | 264 | 0 |
| Extraction code modified, honest vendor signature | `attestation_measurement_mismatch` | 264 | 0 |
| No attestation report | `attestation_missing` | 264 | 0 |
| Correct measurement signed by an untrusted key | `attestation_invalid` | 264 | 0 |
| Attestation report replayed for the same action | `attestation_replayed_or_unknown` | 264 | 0 |
| Unused attestation report for one record presented for another | `attestation_wrong_action` | 264 | 0 |
| Window expired, custodian trusts the time claimed by the client | `ok` | 264 | 4,096 |
| Path B scope with the time claimed by the client | `ok` | 264 | 4,096 |

Contract failures are refused before the index is touched. Presence and attestation are bound to the chunk that the lookup selects, so those refusals follow an index lookup but decrypt nothing. The last two rows are negative controls: a time window only holds when the party that releases keys uses its own trusted clock. In the placement comparison both placements returned the same response from identical ciphertext and index; the embedded variant read 339 contract bytes from the container and the external variant read the same 339 bytes from outside it.

The harness models the custodian, its clock, the container layout, presence and attestation within one process. It has no hardware key isolation and no persistent rollback protection. The contract is readable; HMAC provides integrity within the custodian's trust boundary. Refusals apply to new activations. A response released earlier stays readable for its recipient, and a disclosed raw key opens its whole domain regardless of the window. The results exclude compromise of the custodian or runtime, disclosure of several keys and leakage through the plaintext index. They characterize the reference implementation on a synthetic fixture and are no VSEC result.

## WebAssembly module activation

Install the pinned runtime with `pip install -r experiments/requirements.txt` and run the harness without `--ab-only`. The report then contains `wasm_module_activation`. Without `wasmtime` the section is reported as skipped and the module tests are skipped.

The module source is [`experiments/three_path/usage_tier.wat`](experiments/three_path/usage_tier.wat). It receives one 128-byte record in its own linear memory and returns a 4-byte usage tier. It has no imports, so it cannot reach files, the network, clocks or the host. The compiled module travels in a `B_scoped_chunk_embedded` container as its own encrypted unit with its own key, and its SHA-256 measurement is part of the contract. One activation asks the custodian for the module key under the same release rule as data, decrypts only the module, checks its measurement against the contract, rejects any module with imports, then asks for the key of the one chunk holding the record. The record is copied into the module memory, the module runs, and only its result is returned. Afterwards the record is zeroed in the module memory and in the harness buffers. A Python reference implementation of the tier rule extends the shared oracle, so the module is checked against the same query manifest and expected statuses.

Local run on 3 December 2026 using Python 3.13.18, cryptography 50.0.1, OpenSSL 4.0.2 and wasmtime 51.0.0. The compiled module had 290 bytes and SHA-256 `d3e14c3d2e235fec877448fffe5a0feb623a7ad66f03691a4c071279fc28fcfb`; that value depends on the WAT compiler in the pinned wasmtime release. The extended expected answers had SHA-256 `c6861b234cedf49c61670dbb2d58dda4ff5070aaec8c4791190175ebbe41e54a`. All 76 queries agreed. Each authorized hit used two custodian releases, decrypted the 290-byte module and one 4,096-byte chunk, held at most one record in module memory and returned 4 bytes with no marker. No markers remained after the activation and no Python-level file was opened for writing.

| Check | Outcome | Data ciphertext decrypted |
|---|---|---:|
| Valid module (control) | `ok` | 4,096 |
| Module ciphertext modified | `module_integrity_error` | 0 |
| Module replaced, contract unchanged | `module_measurement_mismatch` | 0 |
| Module importing a host function | `module_has_imports` | 0 |

Two positive controls show that the measurements can fail: a deliberate file write is counted by the audit hook, and `--no-zeroize` leaves the record readable in module memory. The measured scope covers harness buffers, the module's linear memory and file opens for writing that pass through Python audit hooks. Native writes and internal copies inside wasmtime or OpenSSL are not observed. The module runs in the harness process; the sandbox limits what the module can reach, not what the host can read. These results characterize the synthetic harness and are no VSEC result.

## Index proof: storage observer

Run the harness without `--ab-only`; the report then contains `index_proof`. The module is [`experiments/three_path/index_leakage.py`](experiments/three_path/index_leakage.py) and needs no third-party package. The observer holds only the stored index artifact and the fixed membership manifest of 200 fictional identifiers, 100 members and 100 nonmembers, with SHA-256 `ae2c6120b21fbd2aca7e0be19b81075da8a35bc22d9425a0cc29bc682054e2e1`. It knows the index scheme but no secret key and decides offline for each identifier whether it is in the container. The report contains aggregate counts only. Every index must also route exactly like path B's plaintext index for all 4,096 fixture keys, all 76 manifest queries and all 200 membership identifiers.

The four reference indexes route into path B's chunk layout. Path C connects through `INDEX_UNDER_TEST`. The observer test it supplies must be the best known attack on the published scheme without secret keys, and an independent reviewer should confirm that choice.

Local run on 3 December 2026 with the default fixture of 4,096 records:

| Index | Artifact bytes | Keys enumerable | Members recovered without keys | Nonmembers flagged | Members recovered with leaked index key |
|---|---:|---:|---:|---:|---:|
| `plaintext_sorted` (path B) | 90,112 | 4,096 | 100 of 100 | 0 | n/a |
| `keyed_tokens` (HMAC-SHA-256) | 90,112 | 0 | 0 (no test possible) | 0 | 100 of 100 |
| `unkeyed_bloom_keyed_tokens` | 95,236 | 0 | 100 of 100 | 0 | 100 of 100 |
| `keyed_bloom_keyed_tokens` | 95,236 | 0 | 0 (no test possible) | 0 | 100 of 100 |

All four indexes routed all 4,372 probes without error, and every artifact revealed the number of entries. A Bloom screen with public hash positions restores the membership test that keyed tokens remove, so a Positive Bloom design needs keyed positions or another construction that denies offline testing. The Bloom screen uses 10 bits per entry and 7 positions, which gives an expected false-positive rate of about 0.8%; no nonmember of the 100 was flagged in this run.

A keyed-token index is a standard construction. A VSEC index therefore adds something measurable only if it beats `keyed_tokens`, for example by hiding the entry count, by limiting what a leaked index key reveals, or by reducing what repeated queries and updates reveal, while routing without error. This proof covers offline storage observation only. Access patterns, timing and online queries are covered by the membership-signal regression.

## Count proof: hiding the number of records

Run the harness without `--ab-only`; the report then contains `count_proof`. The module is [`experiments/three_path/count_hiding.py`](experiments/three_path/count_hiding.py) and needs no third-party package. The observer sees every stored part of a container: metadata, routing index, optional Bloom screen and protected source. It knows the layout but no secret key. Each observable gives an estimate or an upper bound for the number of records, and the observer keeps the smallest. The game is played for containers of 3,000, 3,500, 3,900 and 4,096 records, and the observer guesses the nearest of those four counts. The protected source is modeled by its layout: one random byte string per sealed chunk of the size AES-GCM would produce. This assumes ciphertext is indistinguishable from random bytes and tests only what sizes and structure reveal. Every variant must route each real key to path B's location and return nothing for 200 random absent keys.

Padded variants round the capacity up to a bucket of 1,024 records. Dummy index entries carry random tokens and masked locations, the metadata stores the capacity, and the source is padded with full-size dummy chunks.

| Variant | Exact counts recovered | Correct guesses of 4 | Distinguishable groups | Storage overhead | Decisive observable |
|---|---:|---:|---:|---:|---|
| `plaintext_index` (path B) | 4 | 4 | 4 | 0% | metadata; index size and last chunk also exact |
| `keyed_tokens_unpadded` | 4 | 4 | 4 | 0% | metadata; index size and last chunk also exact |
| `keyed_tokens_naive_padding` (positive control) | 4 | 4 | 4 | 5.96% | dummy entries with an invalid plaintext location |
| `keyed_tokens_padded` | 1 | 2 | 2 | 5.96% | bucket only |
| `keyed_bloom_real_entries_only` | 0 | 4 | 4 | 6.84% | Bloom fill, within about 1% of the count |
| `keyed_bloom_padded` | 0 | 2 | 2 | 6.84% | bucket only |

Results of a local run on 3 December 2026. All variants routed without error. The single exact count for `keyed_tokens_padded` is the 4,096-record case, which fills its bucket exactly. The two correct guesses for the padded variants come from the two buckets: 3,000 records fall in the 3,072 bucket and the other three in the 4,096 bucket.

Hiding the count needs every observable padded together. Padding the index alone fails because the metadata and the last chunk size still reveal the count. Padding with recognizable dummies fails. A keyed Bloom screen sized for the capacity but filled with real entries only still reveals the count through its fill rate. With full padding the observer learns only the bucket, at a storage cost of about 6 to 7% on these counts; the cost and the residual leakage both depend on the bucket size. Path C connects through `COUNT_UNDER_TEST`. A VSEC container adds something here only if it hides the count at least as well as `keyed_bloom_padded` at a lower cost, or hides it more finely than the bucket, while routing without error.

## Speed proof: query latency as the container grows

Run the harness without `--ab-only` (skip with `--no-speed`), or run [`experiments/three_path/speed.py`](experiments/three_path/speed.py) on its own with `python -B -m experiments.three_path.speed`. At each container size every path answers the full 76-query manifest and must match the expected answers. One warm-up round is followed by five timed rounds. The report gives the median and 95th percentile per query for hits and, separately, for refused or absent queries. Timings depend on the machine and stay out of every counter digest, so compare paths only within one run.

`B_keyed_tokens` is path B with HMAC-SHA-256 tokens in place of the plaintext keys in the index. Its chunks, decrypted bytes, peaks and responses equal path B's per query. Only the number of index entries read differs, because the tokens sort in a different order.

| Path | 1,024 records | 4,096 records | 16,384 records | Growth 1,024 → 16,384 |
|---|---:|---:|---:|---:|
| `A_full_file` | 739 µs | 2,010 µs | 9,841 µs | 13.3× |
| `B_indexed_chunked_aead` | 34 µs | 42 µs | 34 µs | 1.0× |
| `B_keyed_tokens` | 35 µs | 48 µs | 37 µs | 1.0× |
| `B_scoped_chunk_embedded` | 395 µs | 385 µs | 327 µs | 0.8× |
| `B_scoped_region_embedded` | 347 µs | 338 µs | 328 µs | 1.0× |

Median latency per hit from a local run on 3 December 2026 (Python 3.13, x86_64, a shared cloud container). All paths matched the expected answers at every size.

Indexed access is what makes the paths fast: path A grows with the container, while every indexed path stays flat, and at 16,384 records path B is about 290 times faster than A. Keyed tokens cost about 1 to 14% over the plaintext index and hide every key from a storage observer. The scoped reference costs about 0.3 ms per query for contract checks, key derivation and the simulated presence and attestation signatures; the harness creates those signatures in software, which a hardware key or enclave would do elsewhere. This speed comes from the index, not from VSEC: any indexed design gets it. Path C connects through `SPEED_UNDER_TEST`. A VSEC path shows an advantage here only if it stays as flat as path B, and close to `B_keyed_tokens`, while exposing no more than the keyed tokens do.

## Checking a run and the register

Four tools keep runs, reruns and the text of [EVIDENCE.md](EVIDENCE.md) in step. All use the standard library only, except the evidence verifier, which needs `cryptography` with ML-DSA-65.

| Tool | What it does |
|---|---|
| `python -B tools/run_manifest.py write <run directory> --evidence E.. --command "..."` | Writes `manifest.json` from the run's own `stdout.json`: run id, commit, dirty flag, environment and the SHA-256 of the raw output. Does not replace an existing manifest. |
| `python -B tools/run_manifest.py check` | Every run directory with a `stdout.json` must have a manifest that agrees with it. |
| `python -B tools/rerun_check.py <registered> <rerun> [--strict]` | Compares the whole output. Rows are matched by arm, scenario, fault or workload. What is skipped (run metadata, random nonces and salts, token-derived values, wall-clock timings, free text) is listed by path in the tool and counted in the output. Additions in the rerun are listed and fail only with `--strict`. |
| `python -B tools/native_parity_check.py <registered report> <rerun report>` | The same for the native reports of E31, for all three arms; a scale the registered run measured and the rerun did not is a difference. |
| `python -B tools/evidence_check.py` | Abbreviated hashes, run ids and commits in EVIDENCE.md must exist; each phrase listed in `evidence/claims.json` must still be in its row and its value must still be in the raw output. |
| `python -I -B tools/evidence_verify.py <proof.json> --trust <trust.json> [--payload <file>]` | Second implementation of the evidence check, without VSEC code (from the independent Windows check of 6 December 2026). Establishes co-signing by both roles, the opening of the commitment, inclusion under a signed log head and, if present, a recipient's signed receipt. It does not replay the contract and says so in its output: `cosigned_log_entry`, `policy_compliance: not_evaluated` and `delivery` are separate fields (version 2). |

A run for the register starts from a clean tree, writes its output outside the checkout or is committed only after all runs, and gets a manifest. `python -B -m experiments.compromise.run --seed N` makes nonces, salts, secrets and the token key reproducible, so two runs with the same seed can be compared with `--strict` and nothing skipped.
