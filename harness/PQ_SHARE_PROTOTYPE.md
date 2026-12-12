# VSEC-PQ share envelope, phase 2

The software prototype adds a versioned envelope for one 32-byte role share.
It uses the existing token simulator and retains the original research wrap as
a separate format. A reader must select the format from trusted configuration.

## Wire format

The fixed-width header is 42 bytes. It contains the four-byte magic
value, the version, a KEM identifier, a wrap algorithm identifier, the
role, the two PIV slot numbers, and a 32-byte SHA-256 fingerprint of the
recipient's two public keys. The remainder is the ML-KEM-768 ciphertext
(1,088 bytes), the X25519 ephemeral public key (32), the AES-GCM nonce
(12), and the sealed share with its tag (48). Total size is 1,222 bytes.

The [X-Wing draft, section 5.3](https://datatracker.ietf.org/doc/html/draft-connolly-cfrg-xwing-kem-11#section-5.3)
defines the SHA3-256 combiner used here. Both secrets come from separately
provisioned token slots. HKDF-SHA256 derives an AES-256-GCM key from the
combined secret, with a VSEC-PQ domain label, header and KEM ciphertext as
context. This research envelope uses its own format and key provisioning.

The caller supplies the dataset, version, object ID and kind, context,
dialect, policy class, profile and role from trusted state. The header and
encoded binding are authenticated by AES-GCM. The role and recipient
fingerprint are checked before token use. IDs and versions have an exact
unsigned 64-bit integer representation. The same guard refuses floats
including 3.0 and 3.5, strings and booleans. A validly encoded but mismatched
object binding is rejected by AES-GCM after the two simulated token operations.

## Checks

From the repository root, with the harness requirements installed:

    python -B -m unittest discover -s tests -p test_pq_share_wrap.py -v
    python -B -m unittest discover -s tests -p test_harness.py -v

The checks cover the wrap size, both token operations on a valid read,
recipient and role binding, malformed and legacy envelopes, authenticated
context and a two-role rewrap that can still open the original data ciphertext.

This component is exercised with synthetic shares and software tokens.
Authorization and trusted context assembly belong to the calling system.
Connecting a VLM evaluator to that path remains subject to the scope of the
equivalence checks in ARCHITECTURE_PQ.md §12.4.

## Signed manifests and release

A manifest commits to one dataset version. Its signed header records the
dataset, version, number of leaves and Merkle root. A leaf binds the object
context, role, recipient fingerprint, SHA-256 of the encrypted object
(including its nonce) and SHA-256 of its hybrid share envelope. The Merkle tree
uses the domain-separated leaf and node hashes of
[RFC 9162 §2.1.1](https://www.rfc-editor.org/rfc/rfc9162.html#name-definition-of-the-merkle-tr).
The latest-version assertion has its own signature domain and binds the
manifest hash to a validity interval. Both documents have a binary format
with an explicit version and a fixed-size ML-DSA-65 signature.

A role host pins the manifest signer's public key. It checks the signed
latest-version assertion, proof and ciphertext/envelope before the two
simulated token operations. The trusted caller supplies the authorized
binding and time. The verifier retains the highest version and its root for
the lifetime of that verifier and refuses a rollback or a conflicting root
for that version. Restart, backup restore, trusted clock failure and signer
rotation remain outside this in-process check.

## Acceptance runs

The original Python runners use the signed share boundary when started
with the optional flag below. Their comparison arms retain their original
release mechanisms.

    python -B -m unittest discover -s tests -p "test_pq*.py" -v
    python -B -m experiments.vlm_gate.run --manifest
    python -B -m experiments.vlm_gate.cosign --manifest
    python -B -m experiments.aggregate.run --manifest
    python -B -m experiments.fault_injection.run --manifest
    python -B -m experiments.composition.run --manifest
    python -B -m experiments.compromise.run --manifest
    python -B -m experiments.compromise.log_leakage
    python -B -m experiments.compromise.tokens

E12 and E13 accept the original native reproduction sources:

    python -B -m experiments.pq_acceptance.native_scale E13 --native-reference <source-folder> --out <result.json>

The native relay runs after the exact lookup and before projection
decryption in the VSEC arm. It signs the predeclared workload projections
and key-audit objects, not a catalog of all objects at each scale. Setup
and release reads in the relay are counted separately from the native
reader's bytes. These measurements exercise authorization, version
binding and ciphertext integrity during the workload without conflating
them with a full dataset provisioning benchmark.

The E20 audit-log experiment still examines the public log in isolation.
The compromise runner also uses manifest-bound roles and witness in the
E21 token arm. Its witness-side manifest is indexed by opaque slot tokens.
The separate token-knowledge experiment remains a test of the log and
witness view it defines.
