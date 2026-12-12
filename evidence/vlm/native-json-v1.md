# Native VLM JSON contract v1

This is the JSON interface exercised by the local VLM 0.1.1 evaluator in the
E22 follow-up. The evaluator snapshot SHA-256 is
229b01c0299a35eabdf51dc1e2ed567b27dced28efc474c605a8fa1a48c03435.
The experimental FLOW text grammar uses a separate parser.

- [JSON Schema](native-json-v1.schema.json) describes the structural checks.
- [Synthetic projection contract](native-json-v1.contract.json) is a complete example.
- [Decision fixtures](native-json-v1.cases.jsonl) cover the example and its denials.

## Contract shape

| Key | Meaning |
|---|---|
| FLOW | Non-empty contract name. |
| VERSION | Format version 1. This is separate from the source version checked in the example. |
| CONTEXT | Map of required context names to text, bool, int or text_list. |
| ROUTE | A non-empty array. Each route has a unique NAME, a non-empty GUARD, an ACTION and an ARGS map. |
| DEFAULT | The constant DENY. |

A guard has FIELD, OP and VALUE. FIELD names a declared context field. The
supported operators are eq against a typed literal and in against a non-empty
array of literals of that same type. A text_list literal is an entire array of
strings. All guards on a route must match. ARGS maps each output name to a
declared context field. The evaluator copies that field's value to the output.
The action vocabulary is hold, revise and publish_gate.

## Checks beyond the JSON Schema

The evaluator rejects duplicate JSON keys, duplicate route names, references
to undeclared fields and literals with the wrong type. A context must contain
exactly the declared fields. Integer fields require actual integers and reject
booleans, decimal numbers and strings. The evaluator denies when zero or
multiple routes match. Exactly one route must match and its action must be in
the allowlist supplied by the caller.

For the example the caller allows only publish_gate. The source version and
permitted units are fixed policy literals. The host supplies release_ready
from its own checks. The JSON evaluator makes the decision over the supplied
context. Authentication, provenance of host values, and execution of permitted
actions belong to the caller.

The matching decision returns route, action and args, plus context_hash and
contract_hash. Hashes are lowercase SHA-256 hex of compact UTF-8 JSON with
sorted keys, without ASCII escaping. Denials are returned as LabError codes.
The fixture outcomes show the fields needed to compare release decisions.
