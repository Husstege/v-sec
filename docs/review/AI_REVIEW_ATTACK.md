# External AI review, task A: attack the design and the code

You are reviewing **V-SEC (Verified Security) by Emil Husstege**, a research prototype. You did not build it. Your job is to break it. The attached zip contains only the code and the design documents. The project's own results are deliberately left out, so that you form your own view.

## What V-SEC is meant to do

An AI agent (a "connector", for example GPT, Claude or Grok) may read individual fields of a business record (here a synthetic invoice 427: status, amount, iban), and only:

- the fields its rights allow;
- delivered to a recipient key registered beforehand for that connector;
- optionally only after a human approved that exact task with a FIDO2 key: agent, fields, invoice, recipient, expiry and a one-time approval id; the WebAuthn challenge is the SHA-256 of that approval record;
- released by two co-signing role hosts (A and B) that each hold a key share, each evaluate the same pinned policy contract, each re-verify the approval, and each release their share only against the other's signature over a byte-identical decision.

Separately, the DataLense storage format keeps each field projection as an encrypted chunk plus a manifest. After a repair, the manifest is sealed under a 28-byte hardware context and padded to a fixed length, so that a copy of the storage without the context should give nothing away.

## Files in the zip

- `THREAT_MODEL.md`, `ARCHITECTURE_PQ.md`: design intent and threat model.
- `experiments/k9_vault/vsec_direct/`: the broker (`broker.py`) and the client wire format (`wire.py`).
- `experiments/vlm_gate/`: the two role hosts and co-signing (`cosign.py`), the policy contract evaluator (`vlm_subset.py`), the store and unit key derivation (`run.py`).
- `experiments/approval_binding/`: the approval record, the software authenticator (ES256 and ML-DSA-65), the relying party checks with Yubico's python-fido2, and the Windows hardware adapter.
- `vsec-core-snapshot/VSEC-DATALENCE/`: four original DataLense C# files (reader, index-pack writer, mutable text store, invoice-detail materializer), unchanged.
- `vsec-core-fixes/`: the repaired DataLense writer and mutable store, with patches.

## Attacker models

Treat each separately and say which one a finding needs.

1. **Agent.** A connector with valid credentials and rights to some fields, who wants another field, the same field for another recipient, or more releases than approved.
2. **Operator.** Someone who administers the broker host: can change its registry, configuration, stored approvals and files, but not the role hosts' own keys or code.
3. **One role host compromised.** Full control of role A or role B, not both.
4. **Storage thief.** Has one or more copies of the DataLense storage (index packs and mutable stores), not the hardware context and not the keys.
5. **Network.** Can read, replay, reorder or alter requests and responses between the components.
6. **Approval display.** Can change what the approver sees on the screen before touching the key.

Out of scope: denial of service, a compromised operating system or hardware of a role host, and both role hosts compromised together.

## What to look for

- Any way for an attacker above to obtain the plaintext of a field outside its rights, to get a field released to an unapproved recipient key, to reuse an approval or request beyond what was approved, or to make a role release its share without the peer's agreement.
- Any way for the storage thief to learn a stored value, which field or store an object holds, its length, or whether it changed, from the files alone. Check the sealed and padded manifests, the chunk containers, file names, folder names and sizes.
- Code paths that fail open: an exception, a missing field, a parse quirk, a default value or a type confusion that leads to a release or a weaker check.
- Places where the design depends on a value that may not be secret or may not be per installation (for example the hardware context).
- Cryptographic misuse: nonce reuse, missing associated data, unauthenticated fields, downgrade between ES256 and ML-DSA-65, comparisons that are not over the exact bytes that were signed.

## How to report

For every finding:

| Field | Content |
|---|---|
| ID | A1, A2, ... |
| Severity | critical / high / medium / low |
| Attacker model | 1 to 6 from the list above |
| Location | file and line numbers |
| Attack | the exact steps, with the inputs an attacker would send or change |
| Why it works | the code path, quoted briefly |
| Test | a concrete test that would show it, with its expected outcome |
| Confidence | confirmed by reading the code end to end, or a hypothesis to check |

Rules:

- Only report what you can tie to specific code. Mark anything you could not trace to the end as a hypothesis. Do not pad the list; three real findings are worth more than twenty vague ones.
- Do not assume access an attacker model does not give.
- End with: the three findings you consider most consequential, and a short list of the checks you made that found nothing, so we know what was covered.
