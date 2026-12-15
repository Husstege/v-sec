# E60 | Developer Preview 1.2 · local protocol
Design date 2026-12-15. Local draft. No public preregistration. Synthetic input only.
Reference 04badc1f4455b3963ca10a201162c4e4352448e6, E59 tree 221f6ca6b555bbe659916e94ddec498f9de693ef.
Check the 85 entries against the pinned inventory. E59 remains unchanged. Keep new code, results and state outside the reference.

## Question
Can a developer use one typed contract to obtain a minimum task-specific encrypted release with no changes to the E59 reference? Distinguish E60 software results, an E59 control, operator observations and a separate external reproduction. A simulated signer cannot establish hardware properties.

## Decisions and measurements
A1 Check 85 digests and no extra source files. A2 Compare the 14 decisions in E59 order against the published decision table, distinguishing control from API tests. A3 Sales name and phone only. A4 Finance balance and IBAN only. A5 Twelve refused requests with no protected read or reply. A6 Logical reads 216 and 104 bytes. A7 Compare sorted outcomes of Python, C# and TypeScript on the same fixtures, including denials. A8 Inspect example imports for SDK-only access.
B1 Missing session rejected. B2 Identity comes from trusted session. B3 Pending request cannot be collected. B4 Mixed fields denied as a whole. B5 Delivery bound to recipient. B6 Expired request never delivered. B7 At most one collection. B8 Preload 199, admit opening 200, refuse next. B9 Cancel pending before approval. B10 No approval route for clients.
C1 No role secret in application responses. C2 No storage master key in SDK configuration. C3 Verify recipient fingerprint and delivery digest. C4 Both contributions required per field. C5 Verify detached receipt with pinned public key using separate code. C6 Check ordinary logs against known synthetic values. C7 Bind request, signed decision and fields. C8 Report observations of readable data per process separately, mark unmeasured lifetimes.
D1 Concurrent requests cannot exceed configured budget. D2 Reopen durable ledger and check consumption. D3 Interruptions leave pending or expired requests, or committed receipt and usage with no second delivery. D4 Missing dependency fails closed. D5 Document restore boundaries. D6 Reject client policy settings. D7 Hardware path must stop on missing prerequisite, never downgrade.
E1 Hash sources. E2 Record dependencies. E3 Hash measurements. E4 Recompute evidence offline. E5 Repeat installation in a second clean environment. E6 Independent developer uses only SDK and documentation. No agent or author counts as E6.

## Performance
Five series of 1000 software tasks per path on equal synthetic data with separate session budgets. Compare direct, HTTP, Python, .NET and TypeScript. Report scope, warmup, sample count, median, p95, p99, throughput, CPU and peak memory where possible. Separate scale series 512, 10k, 100k, 1M and 6.2M. Generated full-scale input is not the TelNova comparison. Goals: median added HTTP <10 ms, SDK <5 ms on equivalent work. First application <=20 lines, independent integration <15 minutes. Report misses and skipped steps.
## Gate
Capture run ID, source manifest, tool versions, inputs, UTC and errors. Keep failed attempts. Never label the whole experiment passed when hardware, real data comparison or external evidence is missing. Freeze code and protocol before an explicitly authorised public hardware run. Do not publish automatically.
