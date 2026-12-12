# VSEC release plan

The first release should let outside reviewers check one narrow question. For an authorized operation, how much data becomes readable and for how long, compared with standard indexed chunked authenticated encryption? Use full-file decryption to validate the measurement counters. If the measured exposure falls and correctness holds relative to the chunked baseline, this supports an exposure claim for that workload. Index leakage and resistance to other threats remain separate evaluations.

## First public research package

Prepare these materials in parallel for the earliest approved release.

| Include after review | What a reader can verify |
|---|---|
| An edited working paper, evidence register, threat model, roadmap and citation metadata | Which claims are hypotheses, which came from historical reports, and which measurements have been repeated. Credit Emil Husstege. |
| Reproduction instructions and the dependency-free synthetic byte-entropy tests | A repeatable check of the measurement arithmetic. Document the method and result of the historical container rerun and the access requirements for its exact input. |
| A minimal local selective-activation demo with a small synthetic fixture and expected query results, when verified and cleared | Correct answers, denied requests, bytes decrypted, bytes returned and full-source decryptions for a defined operation. Supply the executable or source package only after its rights and dependencies are cleared. |

The paper and verified measurement material can go first if the demo is still in development. Keep the research repository private while reviewing the exact release files. Use the [publication checklist](PUBLICATION_CHECKLIST.md) and [licensing proposal](LICENSING.md) to prepare a clean package from those files.

## First demonstrator

Choose one operation that runs through full-file decryption, indexed chunked authenticated encryption, and the proposed VSEC path. Use the same synthetic source, policy and expected answer. Include authorized hits and misses, denied queries and repeated queries. Capture preprocessing separately from query execution. Give reviewers the commands, a fixture hash, the expected output and per-run counters. Keep May DataLense figures in the historical register. See the [three-path protocol](REPRODUCIBILITY.md#planned-implementation-experiments).

For the first run, start with a small prepared dataset or one locally supplied CSV. Keep the user's file and keys on their machine. Track bytes read, plaintext produced by decryption, peak plaintext counted by the instrumentation, and bytes returned. Record measurement gaps explicitly. Scope a claim about absence of full-source decryption to the operations for which coverage was checked.

## Later artifacts

- **Telco helpdesk benchmark.** Verify that the 6.2 million-record dataset is synthetic and cleared for redistribution. Aim to share the generator, seed, schema and fixed queries, plus sanitized results and comparable baselines. Release the full generated dataset if sharing it materially helps reviewers and the rights and data review support it.
- **Video playback.** Supply a cleared sample and a repeatable seek test. Measure the segments activated, bytes decrypted and whether playback reconstructs a readable file on disk. Report cumulative exposure for complete playback separately.
- **Executable functionality.** If the runtime and dependencies are cleared, demonstrate a small reviewed module with a signed host and a restricted sandbox. Measure which module and input data become readable. Treat this as a test of the chosen module format and host.
- **Original sources and broader implementation.** Review rights and sensitivity per item. Maximize the shareable source, data and methods after that review. Keep original files and non-cleared material in their source archives.

Use the [review brief](REVIEW_BRIEF.md) to collect a second reading of the scope and the claims before release.
