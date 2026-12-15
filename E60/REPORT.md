# E60 · Developer Preview 1.2 · measurement report

15 December 2026 · local Windows x64 experiment · synthetic data · [Nederlandse versie](RESULTATEN.md)

**What a developer can try.** All three clients can verify a release and decrypt the selected fields locally. The [invoice example](examples/assistant.py) receives PAID for invoice 427 after approval. Asking for payment status and IBAN together yields no values. The assistant follows fixed program logic. No live language model took part.

**Where trust ends.** The general service holds both role secrets in one process. The demo trusts one Windows account. Software with access to that account may also access the lab configuration. This setup cannot establish isolation of an untrusted agent from an administrator. A recipient can retain or forward plaintext once released. Use only synthetic data.

## What ran

1. All [28 implementation checks](results/checks-1797326315107231300.json) passed in the completed local suite. The [protocol](E60_PROTOCOL.md) defines 39 broader criteria, assessed individually below.
2. A [separate reference simulation](results/control-1797326222338622200.json) used 512 records. Fourteen decisions matched the expected order, with two releases and twelve refusals. Four released values matched the generator. Each counter advanced from 199 to 200. The 14 source receipts and 14 API receipts describe the same 14 decisions. A local relay recorded 114 frames with zero exact matches for the tested field patterns. Metadata, alternate encodings and timing remain possible sources of information.
3. The [control adapter](control.py) runs the fixed E59 sequence with separate role workers, simulated authenticators and a local relay. The [general API](core/service.py) has two logical roles in one process. The control does not validate physical enforcement on that API. The E59 copy test and physical setup were outside this run.
4. The local packages were tried outside the source directory. The Python example has eight lines including the description. The 15-minute independent integration goal remains unmeasured. The planner uses ten synthetic participants from a set of 500. The separate staff and week generator does not implement a complete scheduling system.

## Timing

[Raw samples](results/bench-1797326068371039700.json) · [method](bench.py). Five series of 1,000 sequential tasks on each of five paths gave 25,000 timed tasks. Each series also had one untimed warmup and a separate refusal. Each test budget allowed 1,001 tasks. All timed tasks retrieved the same two sales fields for record 427 with automatic approval, verification and decryption. Each HTTP task submits and collects a request. The direct path starts with an identified caller. The HTTP baseline uses the same Python decryption without the higher-level SDK methods.

| Path | Median ms | p95 ms | p99 ms | Tasks/s | Measurement process CPU s |
|---|---:|---:|---:|---:|---:|
| Direct | 3.86 | 4.55 | 6.93 | 249.09 | 13.78 |
| HTTP | 18.60 | 21.39 | 25.42 | 49.70 | 34.11 |
| Python | 18.98 | 21.98 | 31.83 | 48.21 | 36.14 |
| .NET | 17.02 | 20.14 | 24.52 | 53.74 | 28.75 |
| TypeScript | 20.83 | 24.38 | 30.18 | 44.22 | 30.33 |

**HTTP missed the target.** The median difference was 14.74 ms against a target below 10 ms. SDK medians differed from HTTP by +0.38, −1.57 and +2.23 ms. Each difference was below 5 ms in this run. Different runtimes and process boundaries prevent attributing those differences to SDK code alone. Other build work ran on the machine. CPU time covers the Python measurement process alone. Throughput derives from the measured durations. Peak load, operator delay, remote networking and deployment costs remain unmeasured.

[Two separate observations](results/observation-1797326593734167900.json) yielded 38 bytes of values, 216 encrypted field bytes and 4,915 JSON delivery bytes for sales. For finance the corresponding sizes were 24, 104 and 4,872 bytes. HTTP headers were excluded. Peak combined working set including setup was 153,124,864 bytes. With logging disabled, the observed standard streams were empty. Production logs still need separate testing.

## Storage

[Storage sweep](results/scale-1797325723619194700.json) using reference code and generated records. Each size was read back in full with 15 additional spot checks. Caching may affect timings. This run did not use the original TelNova table.

| Records | Stored bytes | Write s | Read back s |
|---:|---:|---:|---:|
| 512 | 524,288 | 0.059 | 0.020 |
| 10,000 | 10,240,000 | 0.363 | 0.310 |
| 100,000 | 102,400,000 | 1.083 | 0.511 |
| 1,000,000 | 1,024,000,000 | 7.844 | 4.898 |
| 6,200,000 | 6,348,800,000 | 53.933 | 34.660 |

The largest step took 101.64 seconds including setup and checks for 31 million blocks. The API timing runs used 512 records. The storage sweep provides no timing for 6.2 million API calls.

## Protocol assessment

“Tested” refers to the scenario described. “Partial” means the evidence covers only part of the criterion. Inspection and documentation describe code or instructions.

| ID | Status | Evidence and limits |
|---|---|---|
| A1 | Tested | All 85 E59 files matched the pinned inventory. |
| A2 | Tested | Fourteen ordered decisions in the separate simulation. |
| A3 | Tested | Sales received only name and telephone number. |
| A4 | Tested | Finance received only outstanding balance and IBAN. |
| A5 | Tested | The reference logged no protected field reads or releases on twelve refusals. |
| A6 | Tested | 216 and 104 logical block bytes. Physical disk traffic was outside scope. |
| A7 | Partial | All SDKs agreed on the sales fields and mixed refusal. Only Python exercised all 14 reference decisions. |
| A8 | Tested | Three examples use their own SDK. The lab supplies configuration. |
| B1 | Tested | Empty credential rejected. |
| B2 | Tested | The client cannot provide a different owner. |
| B3 | Tested | No fields released while pending. |
| B4 | Tested | The mixed request was refused in full. |
| B5 | Tested | Another profile could not retrieve status. A different recipient key was rejected. |
| B6 | Tested | A request set to a past expiry was refused. No long-running clock trial. |
| B7 | Tested | Another collection returned already_used, including after reopening. |
| B8 | Tested | With 199 reservations, opening 200 succeeded and the next was refused. |
| B9 | Tested | Cancellation before approval and revocation after approval were exercised. |
| B10 | Tested | No HTTP approval route. The operator uses the same lab account. |
| C1 | Partial | One decoded response was checked for the known role secrets. |
| C2 | Tested | The profile contained its recipient key and no storage master secret. |
| C3 | Tested | Recipient and delivery digest checked. |
| C4 | Tested | Four single-contribution checks in the sales test and eight in the reference. Independent administration remains unproven. |
| C5 | Tested | Separate receipt verification using public test keys supplied with the evidence. |
| C6 | Partial | Two samples without console output. Other logs and memory dumps were outside scope. |
| C7 | Tested | The SDK checked request, signed decision and delivery on the exercised path. |
| C8 | Open | No complete per-process plaintext or memory lifetime measurements. |
| D1 | Tested | Four simultaneous callers competed for one remaining slot. One received data and three hit the limit. |
| D2 | Tested | Reopening the service and ledger preserved consumption and receipt. |
| D3 | Partial | A missing block rolled back a reservation. No power loss or crash at each possible transition. |
| D4 | Partial | A missing block stopped release. Other dependency failures remain to be tested. |
| D5 | Documented | Losing a committed response requires fresh approval. Restore from an older database copy was not tested. |
| D6 | Partial | An invalid owner was tested and the input schema is limited. Configuration tests were not exhaustive. |
| D7 | Inspection | The launcher checks required settings. No hardware run. |
| E1 | Recorded | FILES.sha256 covers distributed sources. No external pre-run timestamp per trial. |
| E2 | Recorded | See environment.json, requirements.lock and bundled distributions. |
| E3 | Recorded | The same manifest covers the supplied measurements. |
| E4 | Partial | Offline verification covers signatures, decisions, percentiles and storage counts. Original temporary keys are unavailable for fresh decryption. |
| E5 | Partial | Reinstalled in an empty directory on the same Windows computer. |
| E6 | Open | No independent developer trial using only the SDK and instructions. |

## Verification and deviations

Run `.\start.cmd verify`, then `.\start.cmd test` from the extracted directory. New results receive separate time-based IDs. [verify.py](verify.py) imports no server, reference or SDK code. Valid signatures establish consistency with supplied keys. They cannot establish operator identity or hardware presence independently. Compare the ZIP checksum through a trusted channel. Replacing the complete distribution can also replace its internal manifest.

Two earlier control attempts failed due to a missing import. The first complete SDK test changed clients during concurrent requests and lost the in-memory request context. The repeat retained one client per request. Keep using the same client. Collection is at most once and a lost reply after commit may leave no recoverable result. The failed files remain available and are reported separately. An early storage setup lacked files for source verification and produced no complete series. The results directory includes a short preliminary benchmark and two short alternative HTTP trials. Both missed the timing target. The distribution includes the HTTP code used for the main run.

## Next experiments

1. Ask an independent developer to build a fourth application using a packaged SDK. Record time, errors and knowledge missing from the guide.
2. Measure the HTTP path by step and repeat the complete benchmark on an idle machine. Expand concurrency and recovery tests to cover lost responses and restores.
3. Separate administration of the operator, role secrets and application. Measure plaintext exposure and lifetime per process. Publish a frozen protocol and source revision before a separately authorised [hardware trial](docs/HARDWARE.md).
4. Evaluate a live AI integration on synthetic records, including handling of released fields, logging and human approval per task. The SDK alone cannot establish suitability for a clinical deployment.
