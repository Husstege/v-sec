# VSEC exact index and Positive Bloom experiment

This local synthetic experiment connects a Bloom candidate screen to the existing DataLense exact CSV matcher and native VSEC chunk activation. The Bloom screen is new research-harness code. The exact matcher and the container cryptography come from the pinned local VSEC revision. This exercises the VSEC lookup for a generated routing catalog, with one sealed catalog per scope. The production sharding topology and a formal semantically dead index are outside the experiment.

## Run

Use the .NET 8 SDK, Python 3.10 or later and `cryptography`. From the repository root, point to the reviewed local `VsecIndexPackReader.cs`.

```sh
python -B -m experiments.three_path.positive_bloom_compare --vsec-source /local/path/VsecIndexPackReader.cs
python -B -m experiments.three_path.positive_bloom_compare --vsec-source /local/path/VsecIndexPackReader.cs --all-candidates
python -B -m unittest discover -s tests -p test_positive_bloom_compare.py -v
```

The runner uses the existing 4,096-record fixture and its 76-query oracle. Fixture SHA-256 is `1ef2a09fc6faff3b26c42e4ffece6d8a90982a0be08d2c01aac3881ea00186f2`. Both arms share the same scoped reference, contract and custodian. They use identical region key bytes as secret inputs. B uses those bytes as its block key. Native VSEC derives its own container keys from the same bytes. Source hash and measurement details for native activation follow the [component experiment](NATIVE_ACTIVATION_EXPERIMENT.md).

On C, admission precedes the in-memory Bloom screen. A positive candidate requires the existing custodian to authorize the routing action. The prepared native catalog is authenticated and opened, and the original DataLense matcher resolves the exact region and record to a chunk and slot. The payload step has a separate authorized activation and verifies the returned record against the same oracle. An exact miss returns no payload even when the candidate screen was positive. The original source stays local and is compiled temporarily with measurement calls and a thin matcher entry point. User records, real keys and the original source are absent from this package.

## Recorded results

Both runs agreed with the oracle on all 76 queries. The normal screen passed all 32 true hits and sent 1 of 24 authorized misses to the exact matcher. The forced-candidate control sent all 24 misses to the exact matcher and returned zero payload for each. Bloom membership outcomes can vary with its ephemeral key. The 20 denied or stale cases used no index or payload reads.

| Counter per authorized hit | Scoped B | Native exact VSEC + Positive Bloom |
|---|---:|---:|
| Logical index bytes read | 132–264 | 11,588–13,199 |
| Logical protected data bytes read | 4,112 | 4,351 |
| Authenticated plaintext bytes, including routing | 4,096 | 15,620–17,231 |
| Peak bytes in tracked plaintext buffers | 4,096 | 33,978–38,811 |
| Payload record markers at peak | 32 | 32 |
| Returned bytes | 128 | 128 |

The index counters include Bloom probes and authenticated catalog opens. The peak comparison includes the tracked decoded CSV string. Marker counts cover payload records. The decrypted catalog contains routing identifiers that markers do not count. Interpreter copies and physical I/O remain outside the measurement. Build, catalog preparation and transport between local processes are outside query counters.

## Storage-only layout audit

| Index artifact | Serialized index bytes | Plaintext fixture key fields in the exposed format |
|---|---:|---:|
| Scoped B plaintext index | 90,112 | 4,096 |
| C native sealed catalogs | 99,917 | 0 |

These are field counts in the stored formats. They do not measure membership recovery or establish a leakage bound. The native containers still expose size and partition metadata. Bloom bitmaps are maintained in memory and excluded from this storage-only audit. The measured difference follows from encrypting the catalogs. An encrypted indexed-B control with the same partition and policy is needed to test an advantage specific to VSEC. The separate aggregate-projection hypothesis likewise needs a reference with equivalent precomputation.

The separate keyed-index reference at commit `7880709` reports that standard keyed tokens and a keyed Bloom screen already withhold directly comparable membership fields from an observer without the key in that setup. It also reports visible record counts and a loss of that protection after disclosure of the index key. That result makes scoped compromise, cardinality leakage and observable query or update patterns the important comparisons. The layout audit above does not resolve any of them.
