# Native VSEC activation compared with scoped path B

This component experiment exercises the original DataLense VSEC v1.2 chunk activation and source verification. Both arms use the existing benchmark fixture, offset routing, scoped contract, time checks and query oracle. The native arm substitutes VSEC for the protected chunk step. The VSEC index, Positive Bloom and hardware-backed policy enforcement are outside this run. This arm is labeled `C_native_activation_only`.

## Baseline after the scoped merge

Both arms now share the single scoped reference in `experiments/three_path/scoped.py`, configured with region keys and an embedded contract. Admission checks run before any index lookup, and both arms obtain the region key through the same custodian release with presence and attestation. The native arm then passes that released key and the chunk's fixture records to the bridge; the reference decrypts its own AES-GCM chunk. A plumbing test with a stand-in bridge checks that both arms agree with the oracle on all 76 queries and that refusals never reach the bridge. With that stand-in, the reference arm reproduces the per-hit counters recorded below for scoped B. The native arm has not been rerun after the merge, because the .NET bridge and the reviewed VSEC source are only available locally. Rerun the command below before citing the native figures against the merged baseline.

## Reproduce locally

With the .NET 8 SDK, Python 3.10 or later and `cryptography`, run from the repository root. Supply the local `VsecIndexPackReader.cs` from the reviewed DataLense revision:

```sh
python -B -m experiments.three_path.native_compare --vsec-source /local/path/VsecIndexPackReader.cs
```

The runner accepts only the reviewed source hash `61f5d895b8d623ff5c00274b7e4eaa42ffd34b0c894c928f008199eb0057f3b5`. It compiles a temporary copy with observation calls around the native AEAD operation and verified payload extraction. The production files stay unchanged. Git contains the new runner and bridge source only. The temporary build uses the installed framework and no package feed. The bridge takes generated chunks and temporary fixture keys over local stdin. It cannot import an existing encrypted object. The final JSON report contains counters and response hashes.

The two arms use identical 4,096-record fixture bytes with SHA-256 `1ef2a09fc6faff3b26c42e4ffece6d8a90982a0be08d2c01aac3881ea00186f2`. They receive the exact same 32-byte fixture scope secret per region. B uses it as the AES-GCM key. The native byte-buffer API uses those bytes as input to its existing container key derivation, yielding native per-container keys. The scope partition and its secret inputs are matched. The internal AEAD keys and serialized containers differ by design. The byte-buffer invocation makes no claim about hardware identity or device authorization.

The native bridge regenerates a synthetic protected chunk before each exercised activation and excludes the setup from query counters. Both paths count logical source bytes, ciphertext submitted, authenticated plaintext, observed plaintext buffers, markers and returned data. They do not measure disk I/O, process-wide plaintext, cryptographic-library internals or comparable latency. The native peak includes the decrypted inner frame and the extracted payload when both are observed. Evaluator copies and uninstrumented buffers are outside coverage.

## Recorded locally on 3 December 2026

All 76 queries agreed with the fixture oracle on status, response size and SHA-256. The 44 other cases (miss, denial or stale version) read no protected source bytes and authenticated no payload bytes in either arm. Each of the 32 authorized hits gave the following counters:

| Counter per hit | Scoped B | Native VSEC activation |
|---|---:|---:|
| Protected source bytes read | 4,112 | 4,351 |
| Authenticated plaintext bytes | 4,096 | 4,195 |
| Peak tracked plaintext bytes | 4,096 | 8,291 |
| Distinct record markers at peak | 32 | 32 |
| Returned bytes | 128 | 128 |
| Markers observed in tracked released buffers | 0 | 0 |

The experiment identifies extra frame and copy bytes in the exercised native activation while both arms expose the same count of synthetic records in their tracked buffers. It establishes local equivalence of results and a measured cost for this container path. A full path C result needs native query routing and authorization connected at the same measurement boundary.
