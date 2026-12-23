# PERIPH-0.3C.4B.2E.1 — Common Security Protocol Consolidation

2026-12-01 · **candidate engineering review / non-normative / no extraction or operational adoption**.

This dated successor supplements, never rewrites, [COMMON-SECURITY-PROTOCOLS.md](COMMON-SECURITY-PROTOCOLS.md). The single RI live decision register remains [RI #15](https://github.com/OpenRGD/rgd-reality-ingress/pull/15#issuecomment-7253396248). [Machine-readable engineering inventory](common-security-review-2026-12-01.json) records exact reviewed commits, historical CI run IDs, source blob commitments, evidence levels, domain boundaries and HOLD gates. The checker validates source/registry consistency, not live security or authority. No new standard, security service, schema, issuer, key, credential, trust store, runtime dependency, permission or deployment.

## 1. What changed since the C.4B inventory

- B.2C actual provider/deny delivery lab: Keycloak human/workload introspection and observed inactivity of explicitly associated tokens; real mTLS checkpoint, durable commit/ACK/confirmation and failure/restart tests. Token inactivity is not global subject, binding, role, Life or resource revocation. Operator reported B.2C Paky-01 PASS marker; 294 expected source-lab executions, full transcript not independently inspected. Operational wheel and main unchanged.
- D.1 [#3](https://github.com/OpenRGD/rgd-periph/pull/3): actual PERIPH projection and Core C2B comparator, 196/196 executions, 49 distinct methods; independently configured expected subject, no first-use binding, all comparison authority flags false.
- D.2A [#4](https://github.com/OpenRGD/rgd-periph/pull/4): actual RI A03/A04 stored access and B.2C deny delivery, 260/260 executions, 65 methods. Explicit synthetic mapping; no live port, proactive silence timer or instantaneous notification.
- D.3A [#5](https://github.com/OpenRGD/rgd-periph/pull/5): actual COG session/Work and deny delivery, 244/244 executions, 61 methods. Separate owner lease and bounded current-state fixture, no real worker or live RI input; close and zero reservations, late ticket/output refusal. Prior CI profiles differ (COG jsonschema 4.26.0 vs PERIPH 4.23.0); joint lab is not a shared supported distribution. Counts overlap retained methods and must not be added as distinct coverage.
- Core [#49](https://github.com/OpenRGD/openrgd/pull/49), [#51](https://github.com/OpenRGD/openrgd/pull/51), [#52](https://github.com/OpenRGD/openrgd/pull/52) exact heads in inventory: actual DSSE/Ed25519 review, explicit anchored hierarchy, durable single-lane checkpoint review; respective CI successful. #52 still lacks authenticated latest state, independent witness, holder, key lifecycle or complete rollback protection. All review authority flags false.
- RI [#17](https://github.com/OpenRGD/rgd-reality-ingress/pull/17) is a documentation-only successor of #15, not M2.1B.2 implementation. Its nine reviewed workflow runs succeed, but its a5 stored #16 sibling remains an independent pin. COG #21 is actual fixture-only Work boundary. CAL [#24](https://github.com/OpenRGD/rgd-calibration/pull/24) independently uses Core signed trust review and CAL recommendation, not an actual appointment or approval. These are engineering evidence, not adoption of Core's later hierarchy or trust store.

## 2. Common semantics, not central authority

| Family | Proposed ownership / reuse | Do not extract or conflate |
| --- | --- | --- |
| CS-01/02 | Core vocabulary, independently selected trust domain and direct actor profile; provider adapter validates actual token/session/holder according to policy | Login, DID/RIN, model, install or device selector is not a robot/Life/Agent binding; no auto-enrollment |
| CS-03 | Domain-specific resource owner defines capability/purpose/consent and local scope | No universal grant record or status.read expansion |
| CS-04 | Use standard DSSE/Ed25519 through vetted existing implementation, exact signed byte refs, independent trust inputs and distinct payload types/keys | No custom crypto, shared publication/identity keys, universal canonical JSON or signature-as-permission |
| CS-05 | Core time vocabulary and independent Chronograf qualification; owner checks currentness and expiry | No conversion of UTC validity to monotonic age; no arrival/retry/replay restamping |
| CS-06 | Candidate reusable bounded authenticated checkpoint exchange, peer/correlation/limits and failure semantics | mTLS/HTTPS is one lab profile, not mandatory RI/COG transport; no global bus or complete-history claim |
| CS-07 | Candidate reusable persistence discipline: private exclusive owner, CAS/monotone state, commit before result, crash uncertainty, external witness | No shared SQLite/file layout, same sequence space, backup policy, retention or automatic reset |
| CS-08/09 | Independent local pre/post gates, terminal closure, resource/byte/time limits and redacted diagnostics | RI alone releases, COG alone closes Work, physical effects separately fenced; no global lock or recall |
| CS-10 | Typed domain-specific evidence and explicit non-inference | No automatic casting from source/integrity/signature/installation/history to access or effect |

**Proposed disposition: ACCEPT common invariants for candidate design; HOLD reusable package/ABI extraction.** Existing common primitives remain in their current repositories. Two actual independent owner code paths were exercised, but synthetic grant mappings and current-state callbacks do not prove operational adoption. Core may standardize common semantics after independent owner review; PERIPH may propose a narrow transport/persistence interface after evidence. No new security repository or mandatory PERIPH dependency. Independently implemented domains must keep their own authoritative state.

## 3. Five distinct checkpoint/receipt concepts (and separate owner fences)

| Concept | Meaning | Not proof of |
| --- | --- | --- |
| Core identity binding checkpoint | Signed exact status in one immutable anchor/hierarchy/receipt/claim lane, direct successor or same bytes | Current holder, actual role/lease, consent or complete issuer history |
| Core retained state digest | Independently maintained expected local state bytes/CAS floor, required on reopen | Latest external state or prevention of rollback of both store and external reference |
| PERIPH deny feed checkpoint and ACK cursor | Authenticated cumulative deny set for exact configured audience/lineage; commit on receiver before ACK, durable sender cursor before confirmation | Positive grant, subject termination, identity-lane checkpoint, instant remote notification or domain cleanup |
| RI evidence checkpoint/ref | Exact content and envelope commitment; selected availability/integrity | Current permission, qualified physical origin, source age or identity |
| EXT / CAL receipt | Artifact admission provenance or independently signed scoped recommendation respectively; distinct domains and signing types | Actual runtime principal, human appointment, accepted calibration or physical permission |

Keep all domain references typed with exact scope and meaning; never equate integer sequence/generation numbers across stores. Separate provider session, Core hierarchy generation/epoch and binding status sequence, PERIPH receiver generation/ACK sequence, RI stream generation, COG Work ticket generation and physical-effect fence. No global numeric clock or common monotone counter. An identity binding denial may affect a resource only through a separately verified owner mapping. Never fabricate a C2D.2 checkpoint from the PERIPH feed or a grant from an ACTIVE signature; root/issuer/status/holder/transport and domain-decision roles remain separate.

## 4. Revocation and time

An authenticated provider can report access-token inactivity; a competent binding/status issuer can declare a binding terminal; a resource authority can revoke a scoped grant or session. These are distinct propositions. C2D.2 retains valid signed terminal denial without needing the revoked holder and even after status expiry; expired ACTIVE is not current. PERIPH B.2C retains denial through lost ACK/restart, but acknowledged checkpoint completeness is limited to the configured lab feed. A future bridge must authenticate the actual relevant assertion and mapping, not equate these states or invent a general positive authorization. Currentness failure closes access; missing knowledge is never ALLOW.

Proposed ordering vocabulary (not shared wire ABI): external decision -> authenticated receipt/observation -> durable local denial commit -> transport acknowledgement -> domain enforcement -> owner outcome. These are separate events; report only what is observed. No same instant, no universal causal completeness, no distributed atomicity or automatic cancellation/recall. A local post-check may withhold an internally completed outcome, not retroactively erase committed History. COG cleanup failure is FAULT, not closed successfully.

Independently bound checkpoint freshness, resource lease, original evidence lifetime, and Work/ticket budget. D.3A 2 s synthetic freshness and Core 60 s signed status interval are different lab controls, not system-wide SLA. Preserve original source, receiver, arrival, assessment and commit times. Chronograf must qualify any relation or return UNRESOLVED. No use of identical labels, wall clock or arrival as proof. Measure actual observed-to-fence delay in future B.4; no timer, partition or revocation-latency guarantee from present labs.

## 5. Persistence, trust hierarchy and privacy

ACCEPT C2C-01..05 and C2D1-01..05 as candidate semantic boundaries; ACCEPT D.2 immutable lane/external pin/CAS/terminal denial discipline. HOLD external witness, authenticated latest state, root/issuer/status/holder rotation, recovery, custody and operational adoption. Root quorum is independently configured; no automatic reduction, no cross-role key reuse. Both local stores can fail if their external anchors and retained state are jointly rolled back. Do not copy Core's store, sign its status with a transport key, or use PERIPH's ACK floor as its external witness. Retention and deletion remain domain owner decisions. No raw tokens, subject mappings, cert keys or credentials in portable RGD or public reports; even hashes can correlate. Minimize diagnostic content, preserve required audit provenance, avoid an unrestricted common audit database.

## 6. Owner gates and sequencing

G-01..G-10 in the inventory are explicitly HOLD. Prioritize E.2 owner reconciliation: request Core C.2D.3–D.5 direction, RI #17 D02/D04/D06 design disposition and pending D.2B/B.3B, COG Work and time bindings, CAL review authority. EVOL/EXT/Manager and physical effect authority remain independent; do not infer acceptance by them. Stable hardware selectors, IMU single-reader lifecycle and exact artifact admission belong to the separate PERIPH/IMU/Pulse/Manager handoff, not identity enrollment. No permission to start services, flash devices, conduct a physical pilot or merge.

E.3 can qualify reusable interfaces only after owner agreement, exact evidence on the live seams, dependency/ABI review and actual independent consumer conformance. RI coordinates B.4; PERIPH owns reusable authority/transport boundary, COG receiver and Work; no competing port. Host integration C.4C/D/E remains gated. Preserve all earlier pins and branches; current work is an additive engineering inventory with verification, not normative schema/ABI publication.
