# PERIPH-0.3C.4B.2E.3B — Portable Interface Design & Conformance Vectors

2026-12-01 · **candidate test design / non-normative / no extraction or operational adoption**. Stacked on exact E.3A #8 `c6080c99a9c518b3372af966e91f17078bf49c5b`; all three prior workflow runs SUCCESS. [Language-neutral JSON vectors](portable-leaf-vectors-2026-12-01.json). This document specifies observable behavior of two narrow candidate leaves, not signatures in a programming language, a common wire ABI, a service, shared runtime, authority or production library.

Core [#57](https://github.com/OpenRGD/openrgd/pull/57) exact 03dddbae66e85a1b9745a0b23e564dbb7b1c4b4a [CI 46763152291](https://github.com/OpenRGD/openrgd/actions/runs/46763152291) SUCCESS adds private durable witness registration; its actual _atomic uses fixed stage and D.2 file identity checks, independent config/state pins, CAS and owner lock. Preserve that owner policy; registration is neither witness history nor current authority. RI #19 remains synthetic complete-pair logical port; D.2B/D.3B, Core actual witness/current state/holder and Chronograf qualification HOLD. No additional E.3A owner approval inferred from submitted handoffs. Actual PERIPH 0.3B/LF host, B.2C length-prefix and Manager length-prefix/half-close code reviewed at pinned sources. Stronger proposed leaf requirements below are **not claims that all existing implementations already pass**.

## 1. Portable test representation

Closed JSON fixture document with synthetic requests, ordered injected observations and expected result, no executable code in vectors. Hex bytes lowercase and exact (no JSON canonicalization of payload), nonnegative integer byte sizes/counts up to 131072 in this first lab, tick values canonical decimal **strings** in 0..2^63-1 to avoid lossy binary64 transport; same local monotonic domain only. Booleans are not integers. Deliberately malformed requests/observations are negative vectors. Steps are finite (max 64 per trace), byte payloads bounded; file vectors have no real path, device or private data. A later owner adapter executes original and candidate mechanisms with scripted source/sink/fault injection, records actual observations and maps only semantically equivalent outcomes. No generated expected output from the implementation under test. Unknown/unobservable result is NOT PASS. Exact profile deviations are recorded, not silently mapped away.

The E.3B oracle consumes observations and checks expected classifications; it performs **no actual read/write/socket, clock sampling, filesystem mutation, fsync, process exit, recovery or cryptographic verification**. Real owner parity/process fault tests belong to E.3C. All fixture limits are lab parameters, not normative bounds, security proofs or SLA.

## 2. LEAF-IO — observable exact bounded byte operation

### Proposed boundary

Inputs: independently selected already-connected bounded byte source/sink; requested nonzero length; finite independent upper bound; absolute receiver deadline and trusted same-domain monotonic observations; exact bytes to write. No peer discovery, TLS/UID authorization, framing, parser, EOF semantics of outer message, retry policy, socket creation or resource grant in this leaf. Check length/limit/payload before I/O. Count confirmed progress only; each requested chunk at most remaining size; never expose partial read bytes. Partial positive progress may continue in same invocation, not replay the message. EOF before exact count is TRUNCATED; zero write progress is NO_PROGRESS. First profile treats interrupted syscall and I/O failure as terminal; alternative safe platform handling requires separate profile review, not automatic retry/reconnect. Adapter returning excess/invalid progress is IO_CONTRACT, no silent clamp.

Every step checks monotonic time before I/O and after completion including final operation. Expiry is exclusive (now >= deadline); invalid/out-of-range or regressed clock fails closed. Check final completion before disclosing success; deadline crossing after receiving exact bytes still withholds. A callback can overrun; no hard real-time preemption or backend deadline guarantee. Timeout result is terminal, even if test clock has not advanced to deadline; classification DEADLINE_EXPIRED means the operation's permitted I/O budget ended/reported timeout, not proof of qualified time. Test trace before/after ticks record observed clock only, not wall or qualified source time.

| Result | Meaning |
| --- | --- |
| OK / LOCAL_READ_COMPLETE | Exact bytes obtained within observed bounds; outer framing/EOF/authorization still owner gate |
| OK / LOCAL_WRITE_COMPLETE | All bytes locally confirmed in bound; no peer receipt, durable commit or exactly-once effect |
| Failure with no call | NO_IO; no source/sink use from this invocation |
| Failed attempted read | READ_CONSUMPTION_POSSIBLE; confirmed prefix count diagnostic only, never payload; owner review/close |
| Failed attempted write | WRITE_DELIVERY_POSSIBLE even at confirmed count zero; never retry automatically or infer zero delivery |

No automatic rollback of consumed bytes. Failure returns no data_hex. Progress count is an internal bounded diagnostic for test only, not proof of exactly what peer observed. Success does not establish a frame boundary; outer owner checks trailing bytes, canonical encoding, multiple messages, half-close and request correlation. PERIPH LF 2 KiB / length-prefix 128 KiB and Manager 64 KiB EOF remain independent.

### IO vectors

34 cases cover fragmented exact binary data, inclusive size/exclusive time boundaries, bad length and type, overflow/range, EOF, partial progress, timeout before/after operation, clock regression, over-reporting, interrupted or failed write, uncertain delivery and signed-63 boundary. E.3C must test real partial reads/writes, actual timeout and blocked callback behavior with original owners; no artificial fresh deadline or relaxed bounds to make old code pass.

## 3. LEAF-FILE — observable private atomic replacement

### Proposed boundary

Inputs: exact nonempty bounded bytes, owner-verified stable private directory descriptor, exclusive owner and validated destination preconditions. Existing owner separately verifies CAS, independent retained floor, scope, target/path ownership and permissions before operation; **the leaf does not implement CAS, witness, ledger or authorization**. Preflight false or non-boolean -> deny before stage. Same-UID trusted cooperating owner and reviewed local Linux filesystem only; not protection against malicious same UID, untrusted parent, competing writers, hostile storage or power loss. Actual adapters must enforce preconditions independently, not accept booleans from untrusted callers.

Ordered phases: CREATE exclusive new private stage (O_EXCL/no-follow, owner-selected stage policy); CHECK regular single-link file identity/mode/owner; WRITE exact bytes with positive progress; FILE_SYNC (file fsync after all bytes); REPLACE same-dir atomic replacement; DIR_SYNC (directory fsync); RETURN local result. Stage collision never opens/truncates/deletes existing entry. No stage promotion. Failure during stage creation or replace may have ambiguous side effects. Known verified stage cleanup only before any replacement attempt, after confirming same stage identity; no automatic cleanup of foreign/unknown stage. Cleanup success denotes observed removal, not durable cleanup or rollback. Cleanup failure never hides primary failure; crash yields no returned result. Stage recovery, path/lock checks, external pins, state encoding, serialization, limits, retention and CAS remain owner policy (PERIPH random staging vs Core fixed stage; no forced layout).

| Target classification | Meaning |
| --- | --- |
| UNCHANGED_BY_OPERATION | No replace attempted in this trace; not independent verification of prior bytes or state |
| REPLACE_OUTCOME_UNKNOWN | Replace attempted, no reliable success evidence; old/new/uncertain state requires owner inspection |
| REPLACED_DURABILITY_UNKNOWN | Replace observed, directory sync not confirmed; no durable result |
| LOCAL_SYNCED | File sync, replacement and directory sync observed; local filesystem evidence only |

Local sync receipt true only after successful RETURN; owner must still verify exact committed state and external retained pin/CAS and govern acknowledgement. Process loss after DIR_SYNC but before receipt has no caller result; new state may exist. Never infer a successful ACK, external witness, durable denial, safe recovery, previous state or permission from these classifications. An uncertain result requires independent owner reconciliation; no automatic reset, re-create, retry, delete, new generation, grant or stage adoption.

### File vectors

30 cases cover exact/partial writes, size and owner preconditions, stage collision and identity failure, write/file-sync/replace/directory-sync failures, known-stage cleanup failure, simulated process loss at each relevant boundary, and return failure after sync. Actual E.3C must execute original stores and reviewed isolated filesystem/process fault cases, prove state/pin checking, old/new/uncertain outcome and no auto-reset; not just pass the trace oracle. Power-loss/filesystem durability and hostile rollback are independent. Core #57 registration storage cannot become the PERIPH denial feed or shared recovery implementation.

## 4. Owner parity plan and acceptance

| Owner | E.3C requested adapter/evidence |
| --- | --- |
| PERIPH | Actual original review/LF and B.2C exact read/write helpers, separately owner frame/peer tests; actual random-stage durable denial commit/failure and receiver ACK before/after evidence |
| Module Manager | Actual original exact/receive/send and half-close/EOF/peer tests; prove no extra bytes/retry, no service-wide deadline claim |
| Core | Actual D.2 and #57 fixed-stage private file primitive + owner independent CAS/pin/commit recovery; no key/issuer/witness disclosure or shared store |
| RI / COG | Review future B.4 local byte transport requirements, keep release and Work independent; no port or Work extraction; no actual adoption until respective live gates |

No production implementation in E.3B; two leaf candidates and all ten retained gates HOLD. E.3C independently executes original owner APIs and proposed adapter traces, records PASS/FAIL/UNSUPPORTED/UNOBSERVABLE per vector/profile and exact source pin; only then consider a minimal replacement implementation for E.3D. Share behavior and negative vectors across Python/Rust without imposing a dependency or language. CI here validates JSON format, exact source pins, frozen prior inventory, independent expected results and negative guard cases on Python 3.10/3.12 normal/-O. No runtime, package, permission, hardware, provider, merge or deployment.
