# PERIPH C.4B.2D.3A — independent COG Work & revocation conformance

2026-12-01 · synthetic source lab only · no operational grant or deployed cancellation.

## Exact inputs

- PERIPH #4 D.2A f0ab5bb7edfb28c463879af02eeade53e5ba9baa, all 3 runs / 16 jobs successful (standalone PR second attempt); #3 D.1 and actual B.2C durable delivery unchanged.
- COG #21 3e745b3c66698d55f0de0914ad6dfe314e90e4b3, actual session lab blob dd214bc0319c31f73ca1973f99afffa454300c90 and owner tests 2df63b652bb7fb91ecc20aeb9424702f01473271. Owner CI 46292987919 successful. Core source afe1a831b950a4e6560f0285a0103fc4eaa343b7 and Core-B 55a034ceb1cdaab8bed6848fcdde85c9436bc9e0 are exactly COG's independent pins.
- RI #15 c11d1dde299bc27e3d5f05c8c9bef9a4451dd41c still design-only; CORE-RI-02 #44 b1b52a0989060b1c6d3ef6f8f7445f5cc4f308bf. D.2B actual live release remains HOLD, B.3B independent owner seam likewise HOLD.

## Ownership and lab boundary

PERIPH delivers deny-only complete checkpoints via actual mTLS, durable receiver commit, ACK and sender confirmation. COG's existing AttentionSessionLab owns the actual C1/CoreBAttentionHost/KernelSession, resource reservations and terminal close. No new queue, scheduler, Work engine, port, issuer, grant schema, role or effect. A successful ACK alone can never admit Work.

One explicit independently supplied synthetic operator decision enables a single immutable fixture lease for the actual COG-generated scope and an exact lab grant-denial tuple. The fixture owner is not an issuer or production binding adapter. The test-local callback reads actual PERIPH durable readiness, exact synchronized generation and denial set, plus a bounded synthetic 2s freshness window, returning the unchanged owner lease or denial. Snapshot generation and COG lease generation are separate: unrelated reconciliation neither renews nor automatically replaces the lease. Explicit pump, never a new network call per sample. No production freshness SLA or qualified clock. On failed synchronization the local snapshot is unusable, and a later heartbeat/operation calls actual COG closure. Reopened stores need fresh reconciliation; a closed session cannot reopen. No autonomous timer or asynchronous cancellation. Appending a remote denial alone does not immediately interrupt the independent local consumer: negative characterization within the fixture snapshot window. No distributed atomicity or recall.

Actual COG pre/post checks must withhold proposals, tickets or outcomes if revocation is processed during the corresponding actual Work call. Internal admission/completion can have occurred before the post-check; it is not retroactively erased. Terminal zero reservations must be verified via original COG close, with old Work inaccessible and no old-ticket replay, not inferred from a denial flag. Actual evidence lifetime is independently preserved; heartbeat without a sample supervises lease, evidence and budget. COG cleanup fault remains explicit, not false PASS.

## Dependency and test scope

Use exact owner COG version-pinned CI dependencies, plus PERIPH's unchanged hash-pinned rfc3339-validator and six wheels only, in the disposable cross-owner CI environment. COG requires jsonschema 4.26.0, unlike PERIPH's existing 4.23.0 lock; do not silently override either runtime lock or claim this is the supported PERIPH distribution. Re-run original 26 COG session and 20 PERIPH revocation methods under this joint test profile; previous isolated profile evidence preserved. No hardware, real identity, actual provider, external stream or operational proof. Distinct test methods vs repeated executions recorded from CI, not inferred.

## Remaining gates

D.3A validates independently owned existing synthetic Work closure using actual deny delivery; D.3B requires actual RI B.2 release and independently reviewed original/receiver/arrival clock mapping, all contributing evidence lifetimes, actual consent/authorization and current-state receipts. B.4 requires agreed bounded transport, isolation and timeout/partition handling. D.2B remains separate. Core C.2C/D trust/issuer/current state, production durable mapping and qualified time remain HOLD. No changes to COG or RI source, installed 01D baseline, PERIPH runtime, old schemas or main. No merge or deployment. Return in COG #21 and the single RI #15 register.
