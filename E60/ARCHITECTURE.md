# E60 v1 wire contract
## Boundaries
The server binds to IPv4 loopback. A locally provisioned profile supplies a random bearer token, Ed25519 issuer pin, store ID, recipient fingerprint and disposable X25519 private key. Only the bearer token is sent in the Authorization header. The service stores digests of session tokens. The approval signer has its own test file. No HTTP endpoint can sign a task or edit policy. The synthetic unattended harness loads the operator key automatically. It runs only in its temporary lab.
## Tasks
| Owner | Task | Fields | Records |
|---|---|---|---|
| sales | customer_contact | naam, telefoon | 1–512 |
| finance | customer_finance | openstaand_bedrag, iban | 1–512 |
| assistant | invoice_status | payment_status | 1–512 |
| planner | workshop_plan | code, days, workshop, capacity | 1–500 |
Use eight decimal digits for a record. Submit one or more distinct permitted fields. The entire request is denied if any field lies outside the policy. The server supplies owner, recipient, store, id and expiry. Session tokens for a profile are persistent within the local lab. The daily limit counts reservations per profile and Amsterdam date. No user chooses a higher limit through HTTP.

## State
POST /v1/requests returns pending_approval, authorized (automated lab only) or denied. Operator decisions are local. GET /v1/requests/{id} returns state. Pending or authorized requests may be cancelled or revoked. POST /v1/requests/{id}/receive checks approval and expiry, reserves budget, reads blocks, signs the receipt and commits the transition in a SQLite transaction. Errors before commit roll back. Expiry during processing may consume a reservation without delivering data. Lost replies after commit are not replayable. GET /v1/receipts/{id} returns the stored signed decision once available. The verify endpoint checks signature and owner scope. Use the pinned client verifier for offline verification.

## Serialization
Strings in the response envelope and receipt body are exact UTF-8 bytes encoded as JSON strings. Signatures cover ASCII E60/v1/ followed by the body bytes. The Ed25519 key is raw hex. delivery is SHA-256 of the UTF-8 envelope string. recipient is SHA-256 of X25519 SubjectPublicKeyInfo DER. Canonical encoding uses sorted keys, compact JSON and ASCII escapes. Blocks consist of 12-byte nonce, AES-GCM ciphertext and 16-byte tag. The authenticated context is vsec-e55-finance-sales-v1.1/{store}/{field}/{record as decimal padded to at least 4}. Each role wraps its own HMAC-SHA256 contribution for the recipient, using E59 X25519, HKDF-SHA256, AES-GCM and associated JSON [role,task,field]. Derive 32 bytes with HKDF-SHA256 over the XOR, using the unit context as info and no salt. Cleartext starts with a two-byte little-endian length and ends in zero padding. SDKs verify the signed scope, digest and authenticated payload before returning decoded fields.

## Two execution paths
General E60 software service uses core/service.py and the reference gate, unit, derive and encoding functions. The API, simulated role secrets and ledger share one local trust domain. A different fixed control adapter in control.py invokes E59 provisioning, separate short-lived workers, task confirmations and gateway exchange. Its seven scenarios per user are selected inside the test harness. The client cannot request these scenarios on the general service. The two successful E59 replies are re-encoded for the E60 SDK. Their inner task IDs belong to E59; the outer receipt IDs belong to E60. E59 consumes budget in its source before the outer API collection, so no distributed transaction is claimed. The two execution paths must not be conflated.
