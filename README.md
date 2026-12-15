# V-SEC (Verified Security)

**V-SEC by Emil Husstege · E60 Developer Preview and E59 Research Prototype 1.1** · https://v-sec.nl · see [RELEASE_NOTES.md](RELEASE_NOTES.md) for what is measured, how to reproduce it and what is still open.

## Build with V-SEC

What should a billing assistant be able to read when someone asks whether an invoice was paid? Try releasing **only the status of one invoice to one recipient**. You can inspect the evidence, run a simulation or adapt the idea to your own synthetic workflow. The research code is free to use under Apache-2.0. E60 offers an experimental local API and three SDKs for synthetic trials. Both logical roles share one process. No production support or hardware validation of the general API is claimed.

| Start here | What you need | What you can check |
| --- | --- | --- |
| [Try the E60 preview](E60/README.md) | Windows x64, Python 3.12 and pip | Run the lab and try the Python, .NET and TypeScript examples with their runtimes |
| [Read 14 recorded requests](DEVELOPERS.md#inspect) | Python 3.12, no packages or hardware keys | Which fields Sales and Finance received and what the source recorded on refusal |
| [Run the invoice simulation](DEVELOPERS.md#simulate) | Windows 11 x64, Python 3.12 x64, .NET 8 SDK | One of 96 packs opens. Eight requests are refused |
| [Design your own experiment](DEVELOPERS.md#adapt) | A synthetic example and a permission rule | One allowed case and the requests your application must refuse |

**[Developer guide](DEVELOPERS.md) · [Contribute or report a reproduction](CONTRIBUTING.md) · [Interactive browser demo](https://v-sec.nl/#demo)**

[Download the Windows kit](https://github.com/Husstege/v-sec/releases/download/v1.2.0-preview.1/V-SEC-E60-1.2.0-preview.1-Windows-x64.zip) · [SHA-256](https://github.com/Husstege/v-sec/releases/download/v1.2.0-preview.1/V-SEC-E60-1.2.0-preview.1-Windows-x64.zip.sha256) · [Results and limitations](E60/REPORT.md) · [E60 software archive · DOI 10.5281/zenodo.25236508](https://doi.org/10.5281/zenodo.25236508)

## Research preprint

Emil Husstege (2026). [A single-record trial of selective field release with V-SEC](downloads/V-SEC-selected-fields-preprint.pdf). [DOI 10.5281/zenodo.25161379](https://doi.org/10.5281/zenodo.25161379) · [SHA-256](downloads/V-SEC-selected-fields-preprint.pdf.sha256) · CC BY 4.0

## Direct downloads for v1.1

- [Full V-SEC v1.1 source and evidence (ZIP)](https://github.com/Husstege/v-sec/archive/refs/tags/v1.1.zip)
- [English E59 kit (ZIP)](https://raw.githubusercontent.com/Husstege/v-sec/v1.1/downloads/V-SEC-E59-English.zip) · [SHA-256](https://raw.githubusercontent.com/Husstege/v-sec/v1.1/downloads/V-SEC-E59-English.zip.sha256)
- [E59 hardware evidence (ZIP)](https://raw.githubusercontent.com/Husstege/v-sec/v1.1/results/runs/20261213T110404Z-1a2a21ba/20261213T110404Z-1a2a21ba.zip) · [SHA-256](https://raw.githubusercontent.com/Husstege/v-sec/v1.1/results/runs/20261213T110404Z-1a2a21ba/20261213T110404Z-1a2a21ba.zip.sha256)
- [TelNova v0.4 customer table (Parquet, separate download)](https://github.com/Husstege/telnova/releases/download/v0.4/telnova-v0.4-customers.parquet)

Zenodo may report too many files for its ZIP preview. Use Download on the record or choose a direct download above.

## TelNova research trials

We are sharing the software, test data and evidence so anyone can try the approach and check the results. Our goal is to make strong data protection affordable for organisations that cannot fund expensive security systems, and to help developers build AI tools that request only the information a task needs. E59 did not measure deployment costs or test a live AI agent.

Use the [TelNova v0.4 release](https://github.com/Husstege/telnova/releases/tag/v0.4). Only the **customer table** is needed for these trials. It contains 6.2 million synthetic records. Each record has four individually encrypted fields and a fifth block containing the other 54 columns. The optional invoice history is outside these trials.

- **[E59 · Measured hardware results](results/runs/20261213T110404Z-1a2a21ba/README.md)** · A Windows source and a separate Linux gateway handled 14 requests for one customer. Sales received name and phone. Finance received balance and IBAN. The other 12 requests yielded no data. [Verify the evidence](results/runs/20261213T110404Z-1a2a21ba/README.md#verify-the-result) or [repeat the trial](E59/README.md) using the [preregistered version](https://github.com/Husstege/v-sec/tree/04badc1f4455b3963ca10a201162c4e4352448e6/E59).
- **[E56 hardware results](E56/README.md)** · Review the [report](E56/E56-RESULTS.md), two measurement archives and offline checker. The hardware run used the [E55 kit 1.1](E55/README.md). Two employees requested data for one synthetic customer with both daily counters starting at 199. The archives intentionally include disposable test recipient keys for verification.
- **[E59 ZIP](downloads/V-SEC-E59-English.zip)** · [SHA-256](downloads/V-SEC-E59-English.zip.sha256). Extract into a fresh folder for simulation. For hardware, use a clean Git checkout containing the exact preregistered E59 folder and record its full commit ID and public push time. Follow the [key registration instructions](E59/README.md#register-your-own-two-keys-during-the-run).

These experiments use synthetic data. They do not establish protection of a compromised running host. See the limitations in each report or protocol.

## Earlier experiments

**[Try E53 on Windows](E53/README.md)** with synthetic data. Use the English kit 1.2 for new trials. Start with the simulation. The hardware trial requires two external FIDO2 keys. See the [original measurements with kit 1.1](E53/README.md#original-measurement-files) and the [additional hardware and simulation results with kit 1.2](E53/README.md#english-kit-12).

Code under the [Apache License 2.0](LICENSE) (with [NOTICE](NOTICE)); documentation and results under [CC BY 4.0](LICENSE-DOCS.md). Credit: "V-SEC by Emil Husstege". The original v1.0 baseline is the public copy of the private research tag `v1.0-research`; see [PUBLIC_COPY.md](PUBLIC_COPY.md).

Research by Emil Husstege on operational data without full-file decryption.

VSEC's Conditional Semantics Architecture investigates whether an authorized operation can use a bounded portion of protected data while the full source file stays protected. An operation may decrypt selected fragments or use an authorized, precomputed projection. The research will measure decryption, plaintext exposure and returned output separately.

The project has three workstreams.

- **VSEC Core** defines selective activation, the authorization boundary and the measurements required to make a bounded claim.
- **Semantically dead indexes** examines what a protected routing index reveals at rest and during lookups. The term is a design goal with an explicit threat model and measurable leakage.
- **Positive Bloom** investigates combining a Bloom candidate screen with exact lookup, scoped activation and verification against the authorized source and version.

## Research files

- [Working paper](PAPER.md) and [evidence register](EVIDENCE.md) record the current claims and their provenance.
- [Threat model](THREAT_MODEL.md) and [roadmap](ROADMAP.md) define the scope, acceptance criteria and independent review.
- [Reproduction protocol](REPRODUCIBILITY.md) includes the command for synthetic measurement checks and the planned VSEC experiments.
- [Licensing](LICENSING.md), [citation metadata](CITATION.cff), and the research-process files [release plan](RELEASE_PLAN.md), [review brief](REVIEW_BRIEF.md) and [publication checklist](PUBLICATION_CHECKLIST.md), which are kept as they were during the research.

Start with [RELEASE_NOTES.md](RELEASE_NOTES.md), then the [evidence register](EVIDENCE.md). `vsec-core-snapshot/` is historical research input: a selection of the original, unpatched product source, kept byte-for-byte because several findings and measurements refer to it; its repairs are in `vsec-core-fixes/`. Some product parts and two archives are not in this public copy; [PUBLIC_COPY.md](PUBLIC_COPY.md) lists them and what that means for checking each result.
