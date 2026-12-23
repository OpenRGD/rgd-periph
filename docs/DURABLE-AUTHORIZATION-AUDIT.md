# PERIPH-0.3C.2 — Durable Authorization & Audit Ledger

**Candidate, non-normative, source-lab only.** Parent `9989a7e4a31711dca411cf5744045d779ca4aa9a` passed operator-reported actual-host source tests (118/118, [record](https://github.com/OpenRGD/rgd-periph/issues/2#issuecomment-7250506062)). No new service, listener, host access or identity issuer. The accepted wheel, owner broker, recovery journal and seven wire schemas stay unchanged.

## 1. Receipt and authority boundaries

The external resolver projection gains a non-secret opaque UUID receipt_id separate from the opaque session handle. It is an independently verified reference only if supplied by a future real trusted authority adapter; the lab resolver uses synthetic IDs. The status-only path rejects missing receipt identity. The receipt is bound by the resolver to exact peer, intent, principal, client/session, grant, scope, audience, clock domain and current policy. Do not mint receipts in the broker or trust a client-provided receipt. No credential format is promoted.

The local ledger consumes a receipt keyed by (verified policy authority_id, receipt_id), and reserves the request UUID globally within the ledger lineage. The committed admission event itself is the consumption record; the derived replay indexes are reconstructed from persisted events, not independent caches that can disagree. Even a new request UUID with an old receipt, or a new receipt with a consumed request UUID, is denied. On a conflict, record replay_denied if there is capacity; if not, withhold status as audit_unavailable. The separate authority's receipt issuance, external revocation, atomic comparison to actual current policy, cross-host consumption and all-entrypoint legacy fencing remain C.3. This ledger is not a distributed authorization service.

## 2. Append-only logical lifecycle

| Phase | Outcome | Semantics |
|---|---|---|
| decision | admitted_read | Atomically commits consumption and admission before any owner read |
| decision | denied / authority_unavailable | No owner read; no unverified principal or receipt assertions |
| decision | replay_denied | Existing request or receipt consumed; no new read |
| result | observed / status_unavailable / authority_unavailable | Actual local read outcome; observed_revision only for observed |
| release | release_allowed / authority_unavailable | Decision to allow/withhold disclosure; only after observed result |

Each result and release matches the exact immutable admission metadata. No second result/release, inferred successful completion, or automatic retry. A crash after admission leaves pending; after observed result and before release leaves awaiting_release. Reopen reconstructs both incomplete states; no implicit finalization. Even a committed release_allowed is NOT proof that bytes reached the client. A post-commit timeout may still withhold the result. The existing snapshot lifetime check remains non-atomic with external revocation; C.3 must close that gap. C.1 volatile test sink remains useful to exercise error paths; the C.2 lab composes the actual durable sink through the same interface. No production runtime switch or automatic ledger creation.

## 3. Local persistence and integrity

SQLite standard-library implementation: private explicit creation-only directory 0700, owner lock and DB 0600, same-UID ownership, no final symlink/hardlink, exclusive nonblocking flock held for store lifetime, bounded database and journal. No fallback if missing/incompatible/corrupted. DELETE rollback journal and synchronous=EXTRA, metadata checkpoint and event insertion in one BEGIN IMMEDIATE transaction. No implicit reset or overwrite. Filesystem and database identity checked before appending. A failed write/commit poisons the live ledger; no further admission until reviewed reopen. A deadline exceeded after a committed admission withholds the read, while the receipt remains consumed. Actual power-loss durability depends on the filesystem/hardware; test process exits are not power-loss certification.

Every event stores sequence, wall-clock recording timestamp (diagnostic, not qualified Chronograf time), canonical local JSON metadata, previous digest and SHA-256. On reopen validate SQLite integrity, bounded size, exact header/version, complete ordered chain, checkpoint, event shape, phase/receipt binding, capacity and replay state. The checksum chain is not a signature, trusted attestation, immutable external log or protection against a same-UID malicious rewrite/whole-state rollback. Never restore an old ledger to regain authorization; an external checkpoint/lineage and backup/retention policy require review.

At most 4096 events, 2048 canonical payload bytes per event and 32 MiB DB/journal per file. Reserve two slots for every admitted read's result/release; unrelated decisions cannot consume those slots. No eviction or auto-compaction, no silent reset on full disk or capacity. Interrupted records can retain reserved slots until a separately approved retention/reconciliation procedure; exhaustion denies new reads. This intentionally prioritizes fail-closed behavior over unlimited availability; production retention, quotas and access/recovery policy must be reviewed before commissioning.

## 4. Minimal audit data

The closed audit-event schema and semantic checks allow only scoped opaque principal/issuer/session/client references, grant, receipt, policy authority, request UUID, capability, policy revision, clock domain, phase, outcome and observed revision. No session handle, bearer token, certificate/private key, raw status payload, device path, media, exception text or full policy. Denied unresolved actors remain null, not forged positive identity. These identifiers are still potentially sensitive; private access, retention, minimization and redaction for any export are separate production requirements. No public export or new Console view; local bounded inspect is a maintenance/testing diagnostic only.

## 5. Acceptance

Real SQLite database files in private temporary directories, actual commit/reopen, independent child process exit after committed admission and before uncommitted transaction completion, corruption/tail-deletion detection, receipt/request replay across reopen, concurrent consumption, capacity reservation, invalid phases/bindings, file permissions/owner lock, failure before and after commit, real TLS/owner synthetic integration and disclosure withholding. CPython 3.10/3.12, normal/-O, existing lock and original host/recovery/conformance suites. No hardware, deployed broker or real credentials. Repeat isolated lab on exact new head before host acceptance. C.3 real resolver/atomic enforcement/revocation and legacy bypass closure, C.4 host integration and D Console remain HOLD.
