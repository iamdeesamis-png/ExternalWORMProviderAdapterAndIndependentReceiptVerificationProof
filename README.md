# ExternalWORMProviderAdapterAndIndependentReceiptVerificationProof — Repo43

## Purpose and safety boundary

Repo43 defines and tests the provider boundary needed to carry Repo42's witnessed anchor records into a genuinely independent immutable store, and to verify provider receipts independently. It models provider capability attestations, compliance retention, object-lock evidence, account/administrator separation, receipt signatures, independent auditor observations, split-view detection, receipt-only recovery, and witness revocation/key rotation evidence.

**This build is offline, synthetic-only and execution-disabled.** It uses a local mock provider and test-only signing keys. No real provider account, external endpoint, production credential, real receipt, live provider connection, network, signup, package install, phone, spend, deployment, execution, release, or GitHub operation is present. The ExternalWORMAdapter wraps the provider contract, but the only provider implementation in this repository is MockWORMProvider. A real vendor-specific connector is NOT IMPLEMENTED.

## Exact live evaluation

- Providers connected: 0.
- Provider receipts verified: 0.
- Real provider accounts: 0.
- Provider capability attestations verified: 0.
- Independent production receipt verifiers enrolled: 0.
- WORM provider status: NOT_VERIFIED.
- External WORM: NOT_VERIFIED.
- Split-view monitoring: NOT_VERIFIED.
- Receipt-only production recovery: NOT_VERIFIED.
- Witness revocation/key rotation: NOT_VERIFIED.
- Ceremony: NO_GO_UNCHANGED.
- Production: BLOCKED_L0.
- Execution enabled: false.

Synthetic test PASS records do not change this live baseline.

## Architecture

Repo41 journal + Repo42 witnessed anchor row
  -> ExternalWORMAdapter
     -> validate Repo42 store digest
     -> validate 2-of-3 Repo42 witness quorum
     -> require designated writer role
  -> WORMProvider contract
     -> put_anchor / get_receipt / list_heads
  -> Provider implementation [MockWORMProvider only]
     -> append-only object creation
     -> COMPLIANCE object-lock model
     -> signed receipt + signed head list
     -> retention metadata + lock proof
  -> Auditor A and Auditor B read independently
  -> HeadVerifier compares signed heads and detects split-view/omission
  -> ReceiptVerifier checks signature, retention, object lock and Repo42 quorum
  -> ReceiptRecovery reconstructs anchor chain from provider receipts alone

## Provider contract

eworm.contract.WORMProvider specifies three methods:

- put_anchor(repo42_store_receipt, retention_until, actor_reference) — append one Repo42 store row; no update/overwrite operation.
- get_receipt(receipt_reference, verifier_reference) — retrieve one signed provider receipt for a registered read-only auditor.
- list_heads(verifier_reference) — return a provider-signed view of all anchor heads and the provider snapshot sequence.

ExternalWORMAdapter verifies the Repo42 row digest and the Repo42 2-of-3 witness quorum before submission. The provider independently rechecks the Repo42 witness quorum and source-row digest. The provider receipt binds the complete Repo42 store receipt, anchor, witness receipt digest, provider object/version, retention metadata, object-lock proof, submitter reference and provider receipt-chain predecessor.

A provider adapter is not considered production-ready merely because it implements these methods. The capability attestation, object-lock guarantees, account boundaries, signature key and receipts must be independently verified.

## Capability attestation and retention guarantees

WORMProviderCapabilityAttestation/1 is provider-signed and pins:
- provider and account references;
- writer, retention administrator, provider administrator and at least two independent auditor references;
- provider key algorithm and public-key fingerprint;
- attestation validity interval;
- append-only writes, COMPLIANCE object lock, retention metadata, signed receipts and signed head listing;
- independent audit reads, receipt-only recovery and object-lock proof;
- minimum retention period;
- explicit denials for provider-admin delete, retention-admin delete, writer delete, retention shortening by retention administrator, and single-administrator override.

This is a contract for evidence that a real provider must supply. A provider's self-assertion is not enough: the capabilities and actual controls must be verified from authoritative provider documentation, configuration evidence, independently signed attestations and tests.

## Account and administrator separation

The synthetic policy requires five distinct role references:
1. Writer — append-only submission. Cannot read as an auditor, delete, overwrite or shorten retention.
2. Retention administrator — may manage approved retention policy but cannot shorten or delete an already locked object.
3. Provider administrator — provider account operations, but no unilateral delete or retention override for locked objects.
4. Auditor A — independent read-only receipt and head verification.
5. Auditor B — a second independent read-only receipt and head verifier.

All references must be distinct. Shared credentials, shared administrative control, a single recovery administrator, or a hidden override path invalidate the claimed separation. The mock's admin_mutation deliberately rejects deletion and retention shortening by one administrator.

The local model can only enforce the declared test policy. It cannot prove real corporate, legal, cloud-account or infrastructure independence.

## Receipt and object-lock verification

WORMProviderReceipt/1 contains:
- provider/account/receipt/object/version references;
- monotonic provider sequence and previous provider receipt digest;
- complete Repo42 store receipt and its digest;
- Repo42 anchor and 2-of-3 witness receipt;
- provider-signed payload;
- retention mode, immutable flag, creation time, retain-until time and explicit no-delete/no-shorten flags;
- object-lock proof bound to the same anchor digest, object reference and retention metadata digest.

ReceiptVerifier checks the pinned provider key, provider signature, attestation validity, role separation, independent auditor identity, exact Repo42 source-row digest, anchor digest, Repo42 witness quorum, retention metadata, COMPLIANCE mode, object-lock proof and retention duration. A mismatch fails closed.

## Split-view and omission detection

Two separately registered auditors obtain provider-signed list_heads observations. HeadVerifier checks both signatures and compares provider/account identity, snapshot sequence, full head sets and latest receipt digest. Different signed views for the same snapshot are an equivocation alarm.

Deletion/omission is detected by comparing the provider's current head set with a previously retained, independently verified head set, and by attempting to retrieve the known receipt. Two auditors who only compare the provider's current view, without a prior independently retained checkpoint, cannot prove that an object was deleted before both began observing. This limitation is explicit.

## Recovery from provider receipts alone

ReceiptRecovery accepts only the provider-signed receipt set. It verifies every provider signature, retention proof, Repo42 store receipt digest, Repo42 witness quorum, provider receipt sequence/predecessor chain and per-log Repo42 anchor predecessor. It reconstructs the ordered anchor chain from those receipts without relying on the Repo41 local journal or Repo42 local WORM file. If provider enrollment begins at a later Repo42 checkpoint rather than the genesis anchor, recovery explicitly reports history_complete_from_genesis=false and preserves the first checkpoint's predecessor reference; it does not claim to reconstruct unanchored history before that bootstrap point.

This demonstrates the recovery protocol against synthetic receipts. It does not prove real provider availability, real object retention, legal immutability or production disaster recovery.

## Witness revocation and key rotation

WitnessKeyStatusEvidence/1 is an issuer-signed synthetic evidence record binding witness reference, key fingerprint, ACTIVE/REVOKED/ROTATED status, effective and expiry times, sequence, predecessor evidence digest and replacement key fingerprint. Revoked and superseded keys fail closed. Rotation evidence must bind the old and replacement fingerprints and verify against the pinned issuer key. Production status remains NOT_VERIFIED until real issuer authority and revocation/rotation channels are independently verified.

## Synthetic failure injection

Run python3 -m eworm simulate. The local mock exercises:
- provider deletion after independent head checkpoint;
- retention shortened after write;
- forged provider receipt;
- two provider-signed but conflicting auditor head views;
- provider capability attestation with unsafe retention-admin capability;
- role collision;
- single-admin delete/shorten attempts;
- witness revocation and key rotation.

Expected synthetic decision: all checks PASS, provider_connections_live=0, live_effect=NONE, production BLOCKED_L0.

Failure injection is test-only and is not part of the WORMProvider protocol.

## Exact steps to connect a real provider — not performed

These steps require separate, explicit David approval at each gate. No provider is selected or connected by this build.

1. Provider selection and account ownership. David names the provider and the legal organization/account that owns the WORM service. Independently verify the provider's official product documentation, legal entity, region, service tier, API, object-lock semantics, retention limits and supported receipt-verification method. Do not infer compliance-mode immutability from marketing claims.
2. Separate identities. Create distinct provider identities for the writer, retention administrator, provider administrator, Auditor A and Auditor B. Confirm distinct operators and administrative recovery paths. No shared login, shared MFA recovery, shared root account or common single-admin override.
3. Retention controls. Configure compliance-mode retention and the required retention period. Verify that no single writer, retention administrator or provider administrator can delete a locked object or shorten its retention. Document governance, legal hold, expiry and recovery behavior.
4. Provider attestation. Obtain a signed capability attestation from the provider or an independently accountable provider security authority. Bind provider/account references, capability claims, object-lock mode, retention minimum, role model, validity period, signature algorithm and public-key fingerprint.
5. Out-of-band key pinning. Verify the provider receipt-signing public key fingerprint through a second trusted channel. Have two independent auditors verify the fingerprint and attestation. Never place production private keys, access tokens or passwords in this repository, chat messages, logs or test fixtures.
6. Adapter implementation gate. Only after David approves the named provider and code-write gate, implement a vendor-specific class conforming to WORMProvider. Restrict the writer credential to append-only anchor writes; auditor credentials are read-only; provider administration is separate. Do not add broad account permissions.
7. Connection gate. Only after separate David approval for that exact provider/account and permission scope, connect the provider through the approved credential manager. Do not reuse a general-purpose administrator token. Record only opaque account, role and key-fingerprint references.
8. Independent receipt gate. After a separate David approval for the first live canary, submit one specifically approved Repo42 anchor. Obtain its provider receipt. Auditor A and Auditor B independently retrieve the receipt and signed head list through separate credentials and compare signatures, retention metadata, object-lock proof, sequence and predecessor receipt.
9. Failure and recovery gate. Independently test retention enforcement, denied deletion/shortening, missing receipt detection, forged receipt rejection, split-view detection, witness revocation, key rotation and recovery using only provider receipts. Preserve signed test results and any discrepancies.
10. Governance decision. A separate reviewer confirms account independence, retention lock, receipt signature, external availability, recovery and audit evidence. David explicitly decides whether any readiness state changes. Repo43 cannot promote ceremony or production.

At every step: missing evidence, unsupported retention guarantees, role overlap, provider split view, failed receipt signature, unknown revocation state or recovery failure means STOP and NOT_VERIFIED. No automatic failover to a different provider and no automatic production promotion.

## CLI

- python3 -m eworm live-evaluate
- python3 -m eworm simulate
- python3 -m eworm verify-live-provider
- python3 -m eworm verify-live-receipts
- python3 -m unittest discover -s tests -v
- ./ci.sh

Runtime: Python standard library plus the already-installed OpenSSL CLI. No package installation or network access.

## Production blockers

- Real provider connector: NOT IMPLEMENTED.
- Real provider account: 0.
- Real provider capability attestation: 0.
- Real provider receipts verified: 0.
- Real independent auditors: 0.
- Real retention lock and object-lock proof: NOT VERIFIED.
- Real provider deletion/retention enforcement: NOT VERIFIED.
- Real receipt-only recovery: NOT VERIFIED.
- Real witness revocation/key-rotation authority: NOT VERIFIED.
- Ceremony remains NO-GO; production remains BLOCKED_L0.

Run python3 run_disposable.py for temporary synthetic test keys. Historical evidence predates sanitization.
