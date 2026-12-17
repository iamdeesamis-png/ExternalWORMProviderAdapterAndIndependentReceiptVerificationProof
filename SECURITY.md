# Repo43 security boundary

- Offline synthetic-only build. No real provider, account, credential, receipt, identity or endpoint.
- Python standard library and preinstalled OpenSSL CLI only.
- Repo42 and the 43 pre-existing upstream repositories are read-only.
- WORMProvider is an interface contract. MockWORMProvider is the only implementation in this repository. No real provider connector or network transport is implemented.
- Provider attestation and receipt signatures use synthetic Ed25519 keys in local test fixtures.
- Role references for writer, retention administrator, provider administrator and two auditors must be distinct.
- No single admin may delete a locked object, shorten retention or override compliance retention.
- Receipt verification binds provider/account, Repo42 store row, Repo42 anchor, witness quorum, object-lock proof and retention metadata.
- Two independent provider-signed head observations are compared for split-view equivocation. Omission checks require a previously retained independent head checkpoint.
- Receipt-only recovery verifies provider receipt sequence, predecessor chain, Repo42 source receipt digest and Repo42 2-of-3 witness quorum.
- Witness revocation and key-rotation evidence are synthetic and issuer-signed; real authority remains NOT_VERIFIED.
- Failure injection (delete, shorten retention, forged receipt, split view) exists only in the mock test harness.
- Providers connected: 0; receipts verified: 0; WORM NOT_VERIFIED; ceremony NO_GO_UNCHANGED; production BLOCKED_L0.
- No network, signup, install, phone, spend, deployment, execution, release, publish or GitHub.
