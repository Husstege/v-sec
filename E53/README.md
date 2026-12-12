# E53 · One approved field out of 96

V-SEC by Emil Husstege · https://v-sec.nl

[Windows kit 1.1](V-SEC-E53-Windows-1.1.zip) · [Protocol in Dutch](PROTOCOL.md) · [SHA-256](SHA256SUMS.txt)

This is a self-contained follow-up to E51. It contains the source and build scripts for a new run with synthetic invoices. The frozen E51 measurements remain unchanged. The source selection is pinned to 616e0e8166771b1dad39db523e8b6ab396cd806e.

## Run locally

1. Verify the zip against SHA256SUMS.txt. Extract the entire archive into a new writable directory. Read README.md and PROTOCOL.md inside it. The prompts are in Dutch.
2. On Windows 11 x64 with Python 3.12 x64, pip and the .NET 8 SDK, start `1-Software.cmd` without hardware. The launcher installs four hash-pinned wheels into the local directory and builds the test tools. No real data is needed.
3. After the simulation passes, the optional `2-YubiKeys.cmd` test needs two distinct external FIDO2 test keys supporting PRF, user verification and increasing counters. It creates new test credentials. Enter PINs only in Windows. Check the entire task and recipient before approving. Cancel if unsure.
4. Keep each measurement zip intact and use `3-Controle.cmd` as described in README.md. Review the evidence before sharing anything. Never send your working directory, secrets or PINs.

## Expected outcome and limits

The simulated Grok client requests the status of invoice 427 for recipient A. One request should release two shares and allow A to read precisely one pack. The other eight should release no shares. The controls include requests before and after the task, reuse, a fresh nonce, other fields, another invoice and a different recipient.

Earlier local runs used distribution 1.0 before public protocol registration. E53 remains registered without project measurement status [M]. Version 1.1 updates the source reference and integrity hashes for new trials. The controls and conditions are unchanged. The initial local results are not an independent hardware replication of this distribution.

The test uses one computer and one account. It does not establish hardware provenance, memory erasure, protection from a privileged local administrator or live Grok integration. Hardware approval uses ES256. This is a research prototype.

Software under Apache-2.0. Original documentation under CC BY 4.0. Third-party terms are preserved.
