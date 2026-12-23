# PERIPH-0.3C.4B.2E.3A — Reusable Security Interface Inventory & Dependency Boundaries

2026-12-01 · candidate engineering inventory; **no extraction, normative ABI, joint approval or operational authority**. Stacked on exact E.2 #7 `fbc8b2f70b006e9a75f0742b6a64c6e49dc43e2c`, all three workflows SUCCESS. Preserve E.1/E.2 registries, original source pins and all ten HOLD gates. [Structured source/interface inventory](reusable-security-interfaces-2026-12-01.json).

## New owner evidence

- Core [#56](https://github.com/OpenRGD/openrgd/pull/56) exact 93dadad3d2afae86655cadee02821748608a7737, [CI 46761709236](https://github.com/OpenRGD/openrgd/actions/runs/46761709236) SUCCESS: RegistrationBook actual dual-signed scope review, bounded local 32-lane book, inert unknown denial, no durable registration or verified requester/disclosure. Core #55 and #52 are still independent signed comparison and retained state, not actual external current authority.
- RI [#19](https://github.com/OpenRGD/rgd-reality-ingress/pull/19) exact 3430f4c8267fb0879c4f69692479325d869b3741, [CI 46762077426](https://github.com/OpenRGD/rgd-reality-ingress/actions/runs/46762077426) and all 11 exact-head workflows SUCCESS. BoundedDeliveryLab / ConsumerEndpoint.take actually implemented, synthetic complete-pair FIFO only; no independent B.2C lease/pre-post current checks or B.2D pending/in-flight/terminal propagation. RI [E.1 disposition](https://github.com/OpenRGD/rgd-periph/pull/6#issuecomment-7328196238) ACCEPT common invariants / HOLD shared runtime/extraction. D.2B/D.3B still HOLD. RI #16 historical stored pin remains independent (reviewed unchanged evidence_access blob also at #19).
- COG #21 actual AttentionSessionLab and KernelSession; Manager #5 actual read-only service/transport; Core #36 manager ABI; CAL #25 and EVOL #53 owner review; original Console #22 merge receiver; Chronograf historical source only. No applicable independent D03 qualification return inferred. E.2 owner requests still open; evidence levels remain distinct. No private IMU source/checkout in this public lab.

## 1. Dependency inventory — observed implementation, not hypothetical common library

The inventory pins 34 selected source/metadata blobs, including 23 Python modules with actual named definitions and selected import statements, and 20 directly observed import edges. AST review reads source without importing it, executing owner functions, contacting a service or installing dependencies. This is a selected static source review, not an exhaustive dependency graph, dynamic-import analysis, SBOM, vulnerability audit or proof of runtime isolation.

| Owner | Actual seams | Dependencies / boundary |
|---|---|---|
| PERIPH | transport.remaining/read_frame/send_frame/handshake; DeliveryReader.reconcile, FeedStore.acknowledge; DurableFence; DurableAuditLedger; project_current; ExternalAuthority.resolve/refresh | Python ssl/OpenSSL, jsonschema, referencing, sqlite3, fcntl; status-specific evaluate, audit, broker and checkpoint types coupled. The candidate code is not the installed host wheel. |
| Core-C | hierarchy_review.signed_record; DurableTrustStore.open/reconcile; ReviewExchange.requests/review; RegistrationBook.register/review_query | securesystemslib DSSE/Ed25519, jsonschema, Linux store; exact prior private source helpers. Registration -> current_witness -> durable_trust -> hierarchy_review. Private exact-pin functions are not stable consumer APIs. |
| RI | review_pair/OrderedPairReview, BoundedDeliveryLab.offer/advance/close, ConsumerEndpoint.take, LocalEvidenceReader.grant/read/revoke | RI owns pair/order/retention, local opaque channel and release; live_delivery imports live_pairing, not a PERIPH transport. |
| COG | AttentionSessionLab.consume_fixture/heartbeat/start_work/finish_fixture/close, KernelSession.submit/ticket/finish/close | COG's original Work and Core-B schema/context; no shared Work implementation or mandatory PERIPH import. |
| EXT/Manager | service_contract.decode/validate_response; transport.call/UnixServer.serve_one, ManagerService.handle | actual Core EXT candidate validator imported by Manager; same-UID local Unix profile, independent installation/jobs/lifecycle. |
| CAL/EVOL | AcceptanceReviewer.review, BitemporalKnowledgeQueries.query | existing owner trust/nominal/history/evidence review, separately scoped approvals and query rights. No inferred domain permission. |
| Chronograf / Console | sync_chronograf; actual Rust imu_ingest / imu::observe | manifest maintenance not qualified clock; Rust receiver owns normalization. No Python adapter replaces either owner. |

Observed graph arrows consumer -> dependency, not authorization edges: PERIPH delivery -> durable store/fence/audit/transport; provider_identity -> external_authority -> transport/durable store; Core registration -> current statements -> durable trust -> hierarchy; RI delivery -> RI pairing; COG session -> COG Work; Manager transport/service -> Core EXT service_contract. Static source imports are not proof of operational availability or granted authority. No new runtime edge is approved.

## 2. Important incompatibilities

| Profile | Actual boundary | Why not one common wire |
|---|---|---|
| PERIPH 0.3B review | UTF-8 JSON LF, max 2048 bytes, TLS1.3, duplicate/float rejection | one review envelope, exact intent and session; not arbitrary byte stream |
| PERIPH B.2C deny delivery | 4-byte big-endian length, canonical ASCII JSON <=128 KiB, distinct TLS peer/challenge | multi-message notification/ACK/confirmation and exact feed lineage |
| Manager read-only | 4-byte length <=64 KiB, exact UTF-8 bytes, half-close/EOF, SO_PEERCRED | same-UID trust and correlated request/response, no multi-frame protocol or TLS requirement |
| RI B.2B | in-process take(channel), 8 complete pairs/64 KiB retained, bounded fixture window | no serialized wire, authenticated lease or in-flight transport ownership |

Reuse existing standard crypto and parsing libraries where appropriate; define exact byte commitment scope, typed domain, errors and negative vectors. Do not copy cryptography, make one canonical serialization, or normalize already signed/committed bytes. Peer UID, TLS certificate pin, signed response, local opaque channel and artifact signature prove different propositions. No fallback from one to another. Local deadline is not a qualified clock, backend completion bound or authority lifetime.

## 3. Shared mechanisms versus owner-only state

14 families classified in the inventory as STANDARD_REUSE, PORTABLE_SEMANTICS, LEAF_EXTRACTION_CANDIDATE, PROFILE_ONLY or OWNER_ONLY. The only two proposed **leaf candidates** are:
- IF-03 / LEAF-IO: exact bounded byte I/O with absolute receiver deadline, typed truncation/oversize/timeout and explicit connection semantics. Framing, EOF, codecs, peer proof, retry and request scope stay owner-specific.
- IF-07 / LEAF-FILE: narrowly scoped byte-level atomic replacement, private dirfd, bounded data, exclusive stage, file fsync/replace/directory fsync and uncertain outcome. Actual PERIPH atomic() encodes a self-checksummed object and random stage; Core _atomic() uses fixed staging name and independently retained exact state pin/CAS with explicit cleanup. Different restart/recovery and threat assumptions. No universal recovery, state layout, external floor, ledger, rollback or deletion API. Validate real process exits, ownership and symlink/hardlink/permissions; not power-loss proof.

PERIPH's SQLite event audit, cumulative deny feed/ACK and Core signed lane/status/store/witness registration are **not substitutable**. Shared commit-before-result and no auto-reset invariants do not imply shared database. Likewise LocalFence, RI LocalEvidenceReader/BoundedDeliveryLab and COG session gates have different lock/thread/queue/Work ownership: no shared state machine, global lock, numeric generation or universal revoke/close operation. Preserve UNKNOWN scoped protective HOLD distinct from authentic terminal denial. No global kill switch, Life termination or disabling independent safety. CAL approval, EVOL knowledge cutoff and effect authority stay independent.

## 4. Dependency policy and packaging gates

- Source/lab dependencies may pin independent owner code for CI; no production import follows. The E.2 cross-owner checks and this static review do not establish adoption. Do not use Python path hacks/private helpers as stable ABI.
- Current PERIPH host package explicitly ships rgd_periph_host only, CPython >=3.12,<3.13 with jsonschema 4.23.0 and hash-locked Linux wheels. CP310 is a separate source-lab lock. COG declares >=3.10 and jsonschema 4.26.0 with different CI version pins. RI base has no mandatory deps; Manager base no deps with optional preview TUF/securesystemslib/jsonschema. No silent version harmonization, lock change, forced provider or crypto dependency.
- Core may own reviewed versioned, language-neutral schemas, semantics and test vectors. A future low-level library, if justified, must be independent of PERIPH broker, provider, Core private helpers, RI, COG, Manager, CAL, EVOL and robot-specific runtime. Consumers opt in only after language/OS/support/lock/ABI, ownership, failure and actual independent conformance review. No Core -> runtime import cycle; no forced Python on Rust Console or Chronograf. No new package, repository or dependency installed now.
- Existing Core EXT ABI -> Manager consumer relationship preserved; Manager installation not physical acquisition activation. RI owns one release port, COG existing Work, PERIPH lifecycle, Chronograf qualification. No global trust service or per-observation central permission query. Artifact, runtime, role, resource and physical gates independent.

## 5. Next gates

E.3B proposed: language-neutral negative conformance vectors and narrowly typed interface design for LEAF-IO / LEAF-FILE, independently reviewed against original implementations. Include partial reads, framing/EOF, timeout and no retry, strict byte bounds; file CAS/uncertain commit, crash-before/after replace, retained-floor mismatch, private path ownership and no automatic recovery. Do not extract production code in E.3B without owner review. E.3C parity/optional package qualification only after those returns, independent actual consumer evidence, Core current/witness/holder, RI B.2C–D, COG B.3B, Chronograf D03 and B.4 isolation. All ten previous operational/extraction gates remain HOLD.

The CI verifies exact sources, selected symbols/imports/edges, boundary classifications, prior registry and no gate promotion using Python stdlib only. No owner runtime import, actual crypto, transport, device or private test rerun; historical CI observations are separate. No runtime, service, permissions, source repin, merge or deployment.
