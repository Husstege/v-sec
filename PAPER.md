# VSEC & Positive Bloom

## Operational Data Without Full-File Decryption

Conditional Semantics, Semantically Dead Indexes, Selective Activation and Verified Information Retrieval

**Emil Husstege · Independent Research · Working draft, December 2026**

## Abstract

An application often needs a small projection or result from a larger protected file. We ask whether authorized queries can be answered without decrypting the entire source file, and whether the same design can bound information exposed by indexes and result verification. We propose measuring the set of byte ranges decrypted, the amount and lifetime of readable data, and the correctness of output relative to a reference. Historical internal measurements inform the experimental design. The integrated Positive Bloom pipeline and its exposure trade-offs remain hypotheses.

## Proposed architecture

An authorized request supplies intent and scope. A Bloom filter may screen for candidate locations. Exact lookup resolves an identifier and version within the allowed scope. VSEC Core activates only the authorized fragment or projection. A source-verification step checks source and version binding and result integrity before a response is released. Access checks apply before any sensitive routing information becomes observable and again at activation and release. A positive Bloom result signals possible membership and grants no access. Negative results are scoped to a current, complete filter version.

Candidate selection, exact routing, policy decisions, decryption, source verification and response emission should each produce counters suitable for a synthetic test. The scope of the zero-full-file-decryption claim includes preprocessing only when it is measured explicitly. For repeated queries, report cumulative unique source ranges and per-query findings independently.

## Evaluation

Compare full-file decryption, indexed chunked authenticated encryption, and the proposed VSEC path on the same synthetic corpus, policies and queries. The full-file path serves as a control for the instrumentation. The chunked path is the reference for claims about additional exposure reduction or index leakage. Report correctness and exposure for approved and denied queries, stale version handling, and update consistency. Position the work against searchable encryption, selective decryption and confidential computing after a technical literature review.

## Status of the evidence

| Statement | Status |
|---|---|
| Byte statistics on a SHA-256-matched container region and two synthetic controls | Measured locally, with matching synthetic results reported by a reviewer on a second environment. The [reproduction protocol](REPRODUCIBILITY.md#byte-frequency-controls) records the commands, sample hashes, environments and scope. These are sample-level format checks and provide no evidence of confidentiality. |
| VSEC native activation and the exact-index demonstrator match indexed chunked encryption on the fixed synthetic workload | Measured locally. Both routes returned the expected answers for all 76 requests. Native VSEC used more tracked plaintext bytes at authorized hits and showed the same count of payload markers. See the [experiment](POSITIVE_BLOOM_EXPERIMENT.md). |
| Protected routing provides a leakage or exposure advantage specific to VSEC | Hypothesis. The [storage format audit](POSITIVE_BLOOM_EXPERIMENT.md#storage-only-layout-audit) found fewer cleartext fields in the sealed catalogs than in the plaintext baseline. The separate keyed-index reference at commit `7880709` reports that standard keyed routing already limits direct membership tests under the stated observer model. No VSEC-specific advantage has been established over that reference. |
| The Positive Bloom prototype can avoid opening the protected exact catalog while preserving correct answers | Measured locally for the fixed fixture. The forced-candidate control confirms that native exact lookup rejects an admitted nonmember before payload activation. General leakage and performance effects remain hypotheses. |
| Precomputed projections reduce readable record exposure on aggregate queries | Hypothesis. Compare with a baseline that has the same precomputation and authorization semantics. |

May DataLense reports belong in the [historical evidence register](EVIDENCE.md). Differences in preprocessing and workload boundaries limit the comparisons that can be drawn from those reports.
