# V-SEC (Verified Security)

**Research Prototype 1.0 by Emil Husstege** · https://v-sec.nl · see [RELEASE_NOTES.md](RELEASE_NOTES.md) for what is measured, how to reproduce it and what is still open.

**[Try E53 on Windows](E53/README.md)** with synthetic data. Use the English kit 1.2 for new trials. Start with the simulation. The hardware trial requires two external FIDO2 keys. See the [original measurements with kit 1.1](E53/README.md#original-measurement-files) and the [additional hardware and simulation results with kit 1.2](E53/README.md#english-kit-12).

Code under the [Apache License 2.0](LICENSE) (with [NOTICE](NOTICE)); documentation and results under [CC BY 4.0](LICENSE-DOCS.md). Credit: "V-SEC by Emil Husstege". This is the public copy of the private research tag `v1.0-research`; see [PUBLIC_COPY.md](PUBLIC_COPY.md).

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
