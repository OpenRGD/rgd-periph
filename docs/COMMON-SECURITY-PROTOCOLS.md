# Common security protocol discovery — PERIPH C.4B evidence inventory

**Review inventory, not a new canonical contract or extracted package.** Requested in [PERIPH #3](https://github.com/OpenRGD/rgd-periph/pull/3#issuecomment-7253377165). Reconcile with Core-B [#11](https://github.com/OpenRGD/openrgd/pull/11) at 55a034ceb1cdaab8bed6848fcdde85c9436bc9e0, Core-C [#13](https://github.com/OpenRGD/openrgd/pull/13) at fa5e8ff713a28b69b7d39b2c18e8c9e0f6c72ee0 and EXT [#18](https://github.com/OpenRGD/openrgd/pull/18) at c8565926c9c4d8c91c916d2c1087205ef80fe531. Existing candidates remain non-normative. RI retains the single [D01–D07 register](https://github.com/OpenRGD/rgd-reality-ingress/pull/15#issuecomment-7253396248) for live delivery; COG [#19](https://github.com/OpenRGD/rgd-cognition/pull/19) at 8c5b6ef11e67518bc126edc92bc1bf7f4bcde046 characterizes actual consumer boundary, not live authorization.

| Candidate family | Classification | Evidence in PERIPH | Generalization / owner gate |
|---|---|---|---|
| Identity/trust | COMMON semantic, GENERALIZE adapter | C.3 peer/client/session; C.4B RFC 7662/8705 TLS/HTTP verification | Separate human, workload, runtime, robot, resource; external IdP/credential custody; no Core-C role-to-grant inference |
| Scope/capability/purpose/delegation | COMMON semantic, DOMAIN profiles | 0.3A exact intent/policy and C.1 restricted owner | Add purpose and source/consumer/runtime scope for RI; no status grant expansion or new issuer |
| Session/lease/time | COMMON semantic, GENERALIZE interfaces | C.3 expiry/current checks, C.4B local UTC interval + monotonic | Core/Chronograf qualified time; RI finite lease and COG Work deadline, no renewal on arrival |
| Authenticated transport | REUSE standard primitives; GENERALIZE channel | C.4B distinct authority peer pin, bounded HTTPS; C.1 connected mTLS | mTLS is candidate, not mandatory universal transport; RI/COG local sandbox and narrow transport need review |
| Revocation/fencing | COMMON invariant; GENERALIZE adapter | C.3 serialized local fence, C.4A persistent deny/checkpoint, C.4B current checkpoint ref | Distinct release/consumer/effect fences, real external notification & consistency; no global lock or preemption claim |
| Replay/audit/recovery | COMMON invariant; GENERALIZE persistence | C.2 durable receipt and event order, C.4A restart reconciliation | Stream session quota and aggregate audit vs per-status receipt; external anchor/retention; no global SQLite or shared state |
| PERIPH host status/lifecycle | DOMAIN ONLY | actual broker, restricted status port, original seven schemas | PERIPH owner; no RI delivery, Work or Somatic authority from status |
| Observation provenance/Work/effect | DOMAIN ONLY | not implemented in PERIPH | RI, COG/Core and Somatic maintain their own owner boundaries; no duplicate planner, observation store or actuator gate |

Common principle: independent current authority, default deny, exact binding, bounded time and resource budget, no implicit privilege from identity/model/install, owner-side enforcement, revocation and restart reconciliation, auditable scoped decisions. Separate contract, verified projection, implementation and operational approval. No extraction/repository or shared ABI until Core disposition and at least two independent actual consumer conformance profiles; this inventory and the test adapter are evidence for that review, not RI/COG implementation.

## RI D02 / D04 / D06 dispositions

- D02 **ACCEPT design / HOLD operational authority:** one RI-owned opaque channel, purpose=cognition, exact source/consumer/runtime/session and independent payload consent. Distinct finite lease; status.read grants neither raw data nor acquisition. At every release and consumption verify current eligibility, local generation, original deadline, source/sequence and finite count/byte/rate budget; no payload on deny. C.4B supplies candidate authenticated resolver pattern, not a stream grant/port. No new issuer or independent copy of RI contract.
- D04 **ACCEPT / CHANGE in future profile:** authoritative lease must cover full Work lifetime or approved earlier expiry fence; revocation, context loss, expiry, source/session loss must reach existing COG/Core close/fence and reject late outcomes. Do not infer cancellation from input rejection. C.3 orders local regions only; C.4A/B checkpoint comparison does not prove cross-process revocation timing. COG #19's actual tests expose this gap. COG/Core own Work acceptance; Chronograf qualified original time; no arrival/replay renewal.
- D06 **ACCEPT design / HOLD transport selection:** RI coordinates B.4. Reuse TLS authentication, strict correlation, bounded frames, independent scope and time, negative cases if compatible. HTTPS is authority lookup in C.4B, not the sample transport. Do not force mTLS or the same HTTP endpoint on isolated COG; evaluate host-mediated read-only pipe or narrowly reviewed local IPC and verify actual process identity, sandbox and no bypass. No raw socket, token/store/device mount, new permission, fallback or activation.
- Keep D01/D03/D05/D07 with existing owners; no extra acquisition or physical pilot. Proposed 10 Hz/60 s stream budget is not a permission. Do not replicate per-status durable writes and five online authority calls per sample. Use reviewed bounded session admission + current release/consume fence + session revoke/close/outcome audit aggregation; quantify latency/revocation delay, no silent cached ALLOW.

## Cross-owner negative conformance candidates (not executed in RI/COG here)

| Case | PERIPH source-lab evidence | Required other-owner case |
|---|---|---|
| Foreign issuer/client certificate/audience/scope | C.4B introspection and TLS mismatch | RI channel cannot read another source or purpose; COG no Work from foreign runtime |
| Subject/session/receipt substitution, stale policy | C.3/4B exact current correlation | RI lease bound to immutable session/consumer; COG context and ticket substitution denied |
| Expiry/clock ambiguity, replay | C.2–4B deadline and receipt tests | RI no restamping/sequence renewal; COG original receipt and lease expiry |
| Revoke after admission/before release | C.3/4B recheck and changed checkpoint | RI withhold data, COG close/fence and reject late result |
| Missing/corrupt/stale checkpoint or authority outage | C.4A/B startup and mismatch | No live resume/new session until authoritative reconciliation |
| Audit/storage unavailable and legacy bypass | C.1–3 mandatory audit and raw refusal | Session admission/revoke audit fail closed; no raw stream or sandbox bypass |

Use actual owner implementations with exact pins and negative tests before extracting reusable code. Do not infer operational authentication or conformance from these proposals or from COG characterization PASS.
