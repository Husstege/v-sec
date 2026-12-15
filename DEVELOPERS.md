# Build with V-SEC

V-SEC by Emil Husstege · [Website](https://v-sec.nl/) · [Contributing](CONTRIBUTING.md)

Start with a small question. Can a support assistant answer "Has invoice 427 been paid?" while the amount and bank details stay sealed? This guide separates reading a recorded result, running a new trial and designing an application. No V-SEC account is required.

These are research examples with synthetic data. The E60 API and SDKs are experimental. Never use real customer records in the kits.

## Try the E60 developer preview

[Download the Windows kit](https://github.com/Husstege/v-sec/releases/download/v1.2.0-preview.1/V-SEC-E60-1.2.0-preview.1-Windows-x64.zip) · [SHA-256](https://github.com/Husstege/v-sec/releases/download/v1.2.0-preview.1/V-SEC-E60-1.2.0-preview.1-Windows-x64.zip.sha256) · [Guide](E60/docs/en.md) · [Nederlands](E60/docs/nl.md) · [Measurements](E60/REPORT.md)

Use Windows x64, CPython 3.12 x64 and pip. Verify the archive, extract the complete E60 folder and open PowerShell there. For .NET and TypeScript examples also install .NET SDK 8 and Node.js 24+.

```powershell
.\start.cmd quick
.\start.cmd verify
.\start.cmd examples
.\start.cmd test
```

The quick demo automatically approves the synthetic sales and finance tasks. Expect 216 and 104 encrypted field bytes, followed by `already_used` on repeat and `denied` on a mixed request. For explicit operator approval follow the [invoice exercise](E60/docs/en.md#manual-simulation). The [assistant](E60/examples/assistant.py) can receive PAID. Adding IBAN denies the entire request.

The general service holds both role secrets in one process. Its separate E59 control uses simulated authenticators. No live model or physical security keys participate. Keep .runtime private. [Report a reproduction](CONTRIBUTING.md) with the version, environment, expected result and observed outcome.

<a id="inspect"></a>
## 1. Inspect a published result on any desktop

Use Python 3.12. This example needs no packages, network access at runtime, external keys or customer database.

1. Save [inspect_e59.py](https://raw.githubusercontent.com/Husstege/v-sec/main/examples/inspect_e59.py) and the [E59 hardware ZIP](https://raw.githubusercontent.com/Husstege/v-sec/v1.1/results/runs/20261213T110404Z-1a2a21ba/20261213T110404Z-1a2a21ba.zip) in one folder. Keep the ZIP intact. [Review the example](examples/inspect_e59.py) and [compare the published checksum](results/runs/20261213T110404Z-1a2a21ba/20261213T110404Z-1a2a21ba.zip.sha256).
2. Open a terminal in that folder. Run the command for your system.

**Windows PowerShell**

```powershell
py -3.12 inspect_e59.py 20261213T110404Z-1a2a21ba.zip
```

**Linux or macOS**

```sh
python3.12 inspect_e59.py 20261213T110404Z-1a2a21ba.zip
```

With a full checkout of the current main branch, run `python examples/inspect_e59.py` from its root using Python 3.12. The script locates the published ZIP in the repository. The example was added after the v1.1 tag.

```text
Sales: naam, telefoon (216 encrypted bytes read)
Finance: iban, openstaand_bedrag (104 encrypted bytes read)
14 requests | 2 released | 12 refused
Recorded encrypted bytes read on refusal: 0
```

The field names come from the Dutch fixture. Sales received name and phone. Finance received IBAN and outstanding balance. Both signed a mixed request with forbidden fields. The source refused each **whole request**. The counters started at 199 and each employee reached 200. This was one customer in an encrypted store of 6.2 million synthetic records. Encrypted block reads are reported by the source itself.

The example checks the exact archive digest, reads the 14 rows and checks for reads or deliveries on refusals. It does not authenticate signatures, decrypt fields or replay a hardware run. A checksum mismatch means you need the exact original ZIP, not the kit ZIP or a recompressed copy. For a stronger check, follow [Verify the result](results/runs/20261213T110404Z-1a2a21ba/README.md#verify-the-result) with the public customer table. The two disposable recipient keys in that archive are for this synthetic test only.

<a id="simulate"></a>
## 2. Run a fresh simulation on Windows

E53 is a **separate** invoice experiment. The client named Grok is a simulation. No prompt or data goes to a live AI model. The [browser demo](https://v-sec.nl/#demo) is another way to explore the idea without installing anything.

1. Use Windows 11 x64, Python 3.12 x64 with pip and the .NET 8 SDK. Download the [English E53 kit 1.2](https://raw.githubusercontent.com/Husstege/v-sec/v1.1/E53/en/V-SEC-E53-Windows-1.2.zip). In PowerShell, in the download folder, run `Get-FileHash .\V-SEC-E53-Windows-1.2.zip -Algorithm SHA256`. Compare with [SHA256SUMS.txt](E53/en/SHA256SUMS.txt) before extracting.
2. Extract into a fresh, writable folder. Run `1-Software.cmd` as a standard user. The first run downloads pinned Python dependencies and builds two .NET utilities. No security key is required.
3. Expect `E53 PASS simulation` and exit code 0. Recipient A can read only the status of invoice 427. The other 95 packs stay sealed and eight requests are denied. Keep the ZIP and checksum under `metingen/simulation`.
4. To check a ZIP, extract a fresh copy of the same kit version and drag the ZIP onto `3-Verify.cmd`. Look for `VERIFIED`, the mode, run ID and digest. Keep failure output too. For a failed installation use a new extraction.

**Optional hardware run.** With two external PIN-configured FIDO2 test keys supporting PRF, user verification and increasing counters, use `2-YubiKeys.cmd` in the successful simulation folder. [Read the registration steps](E53/README.md#use-your-own-keys) first. Enter PINs only in Windows. Confirm the exact task and full recipient fingerprint. Cancel if they differ.

For the larger experiment see [E59 setup](E59/README.md). It requires a separate Linux host. Start with the 512-row smoke test. Use the specified preregistered checkout for hardware. The current main branch is not a substitute for that checkout.

<a id="adapt"></a>
## 3. Design a first application

Write down the smallest useful answer and the information the application must never receive. These are design exercises, not supported integrations.

| Example | Approved output | Test a refusal |
| --- | --- | --- |
| Municipal assistant | Status of one fictional application to its applicant | Add an attachment or change the recipient |
| Billing assistant | Payment status of invoice 427 | Ask for the amount, change the invoice or reuse the approval |
| Customer service | Name and phone of one synthetic customer | Add a bank field or exceed the employee's budget |

Start in a separate project. Keep the reference kit unchanged so you can compare results. Use the [E53 protocol](E53/en/PROTOCOL.md) for a single task or the [E59 protocol](E59/E59_PROTOCOL.md) for job permissions. Trace the [gateway](E59/relay.py), the [verification code](E59/audit59.py) and a [recorded run](results/runs/20261213T110404Z-1a2a21ba/README.md) before choosing an integration boundary.

- Record the actor, purpose, field, record, recipient, expiry and permitted uses. Keep enforcement at the data source. Give the assistant only the permitted answer.
- Test an allowed request and deliberate refusals. Capture what was requested, which blocks the source read and what the recipient could actually decrypt separately.
- Measure user effort, latency, failures, recovery and costs against the current workflow. Include a baseline with equivalent permissions.
- State who controls the roles and counter. E59 used one Windows account and a separate Linux relay. It did not demonstrate independent administrators, protection against a compromised running source, live-model behaviour or a full workday.

[Share a result or propose an example](CONTRIBUTING.md). Use the [threat model](THREAT_MODEL.md) to document what you trust. See [licensing](LICENSING.md) before redistributing.
