# Contributing to V-SEC

You can help by reproducing a trial, improving the instructions or building a small example with synthetic data. Start with the [developer guide](DEVELOPERS.md).

## Report a result or a documentation problem

Open a [GitHub issue](https://github.com/Husstege/v-sec/issues/new) with a short description. For a reproduction, include the following details when available.

- Experiment, kit version, commit or tag and published checksum
- Simulation or hardware, operating system and runtime versions
- Steps, expected outcome, observed outcome and exit code
- Any differences from the protocol, including changes to the setup or input
- A digest of the measurement ZIP if available

A refusal or failed installation can be useful evidence. Review all material before sharing. Start with a summary. Do not post personal data, raw working folders, credentials, PINs, private keys, SSH files, authentication material or unreviewed logs.

## Propose a change

1. Check [existing issues](https://github.com/Husstege/v-sec/issues) and describe the use case and its limits. For a new experiment, write down the acceptance criteria before collecting results.
2. Work in a branch of your fork. Keep archived runs, protocols, hashes and published kits unchanged. Put new examples in their own directory or file.
3. Open a pull request against `main`. Describe how to reproduce your change, what you tested and what remains untested. For a permissions example include at least one successful case and one refusal. Label simulations clearly.
4. For this guide's example, run `python examples/inspect_e59.py` from the current repository root using Python 3.12 and compare the four lines with the [expected output](DEVELOPERS.md#inspect). A different ZIP must exit with code 1.

## Sensitive concerns

For a suspected security issue, send a short, non-sensitive description to [info@v-sec.nl](mailto:info@v-sec.nl) first to agree on a private follow-up. Keep sensitive details out of public issues and pull requests.

## Credit and licences

V-SEC by Emil Husstege · https://v-sec.nl

Research code uses [Apache-2.0](LICENSE) with [NOTICE](NOTICE). Original documentation and results use [CC BY 4.0](LICENSE-DOCS.md). Third-party materials retain their own terms. Identify any external material and its licence in your contribution.
