# E55 · Finance and Sales · English Windows kit 1.1

V-SEC by Emil Husstege · [v-sec.nl](https://v-sec.nl)

This commit adopts [the E55 protocol](PROTOCOL.md) and [the exact kit](V-SEC-E55-1.1-review.zip) as the specification for a subsequent physical trial. The previously frozen files retain their draft and review labels for byte-for-byte comparison. The operational clarifications at the end of the protocol govern the implementation. This commit contains no trial result. Local development simulations predate this registration.

## What is available

- [Kit ZIP](V-SEC-E55-1.1-review.zip) and [unpacked source](kit/) · [SHA-256 checksums](SHA256SUMS.txt)
- The expected ZIP SHA-256 is `07ded5468bbfa34356485dd7a6d54b685b546c7a934913876af80c0790bf26cd`.
- The protocol SHA-256 is `9fd21a5f904e79439fd6ba9d5e319e3aa5c605c8884b074ac026afa2bdf21b86`.
- Windows 11 x64, Python 3.12 x64 with pip and .NET 8 SDK. Follow the [English instructions](kit/README.md). Extract the ZIP to an empty writable directory. Run `1-Simulation.cmd QUICK` for 512 generated rows or `1-Simulation.cmd FULL` for a 6.2 million row generated workload. Neither requires physical keys.
- The V04 trial requires a separate synthetic customer table, SHA-256 `2f756f940ff9ea17e0374d6d1698b0c2878fa565867a206a358365458fa036a7`. The table is not included in this publication. References to a public input in the draft describe the intended distribution. This commit alone does not enable reproduction of the V04 hardware run. Do not supply production data.
- The physical test requires a passing V04 simulation followed by two external FIDO2 keys with PINs, user verification, increasing counters and WebAuthn PRF support. The keys are registered locally by the kit. Use a fresh folder for each independent run.

## Scope of the trial

One Windows account, two employee roles, one synthetic customer, two counters starting at 199. The writer authenticates 31 million blocks across the customer table. The separate copy controls measure a file scan, delivery decisions and selected decryption attempts. They do not attempt 31 million unauthorised decryptions or model a running-host compromise.

A successful evidence archive deliberately contains two disposable test recipient keys that let reviewers reconstruct four synthetic field values. Keep the work directory private. Review evidence before sharing. There is no manufacturer attestation or external replication claim.
