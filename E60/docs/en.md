# E60 developer guide
Extract the complete package to a short writable Windows x64 path. Supply CPython 3.12 x64 with pip via VSEC_PY, the Codex Python runtime or py -3.12. For all clients use .NET SDK 8 and Node.js 24+ with native TypeScript support. The local installer checks the distribution manifest and installs bundled Python wheels under .runtime. The .NET examples restore from the included package feed. No accounts, production records or physical keys are needed for simulation.

## Run
From PowerShell in the extracted folder use `.\start.cmd quick` for two successful releases, two replays and two mixed denials. Use `.\start.cmd examples` for all three examples. Use `.\start.cmd test` for software checks plus the scripted E59 reference control. Use `.\start.cmd verify` to validate recorded results. The bench and scale commands are separate; allow 20 GB free temporary space for scale. The standard demo uses automatic fixture approval.

## Manual simulation
Run `.\start.cmd serve` in terminal one, `.\start.cmd assistant` in terminal two and `.\start.cmd operator` in terminal three. Inspect the pending task and type APPROVE or REVOKE within five minutes. No hardware factor is present in this mode. Stop the service with Ctrl+C. Never share .runtime or the server configuration. The demo trusts one Windows account.

## Package integration
Install the local Python wheel from packages with pip and --no-index --find-links offline. For .NET reference Vsec.E60 version 1.2.0-preview.1 using packages and offline as local NuGet feeds. For Node install the tgz with npm and import VsecClient from 'vsec-e60'. Set VSEC_PROFILE to the absolute path of one test profile under .runtime/operator-lab/clients and VSEC_PORT to the selected port (default 8760).
Use the same client instance for request and receive. The SDK binds delivery to the original in-memory request. Do not retry collection after a lost response. Check status and receipt first. If necessary request new approval. Consumption is at most once.
See [Python](../examples/assistant.py), [C#](../examples/administration/Program.cs), [TypeScript](../examples/planner.ts), [OpenAPI](../openapi.json) and [wire format](../ARCHITECTURE.md).

## Interpretation
The synthetic software demo uses two logical roles in one service. The scripted control uses the frozen E59 workers and a local relay with simulated authenticators. No live model or external hardware replication has been tested. The clocked trials include client-side verification. The 6.2 million generated rows belong to a separate storage sweep. Never infer production readiness from a simulation. The [English report](../REPORT.md) and [Dutch report](../RESULTATEN.md) record failed attempts and unmet targets.
