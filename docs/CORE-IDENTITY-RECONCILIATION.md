# PERIPH-0.3C.4B.2D.1 — Core identity authority reconciliation

2026-12-01 · candidate owner review, not a normative contract or runtime integration.

## Exact reviewed inputs

- PERIPH #3 B.2C `a17c841a21755aa3c72fc8a4d3137937b52137c8`; provider_identity.py blob `14246e84dd40e1fc6e32f6cdfe1ece29e0bd3127`. Actual provider and revocation CI 46695231656 success; operator reports host PASS marker, 294 expected source-lab executions (full log not inspected).
- Core #45 C.2A `e20d9c4a7c82fabef9b6f745de000be8292c5d39`.
- Core #47 C.2B `e9440dbfca6e6ec0f3359f19ab2e6d2b0436af57`; principal_binding.py blob `f61e68a7bb5a3be3e1f85b376088f919d8c3b04f`, schema blob `54ce1b73e87ccd234a57206ad826b5bc0ea05801`; CI 46703324941 success.
- Core-C #13 original validator and schema remain unchanged; no #38 association adoption or automatic repin. Dedicated source-lab workflow checks exact Core-C.2B and original PERIPH source commitments.

## Owner disposition

ACCEPT means accept the proposed semantic separation for candidate design, not approve a normative record, trusted issuer, enrollment, grant, or production use.

| Decision | Disposition | PERIPH boundary |
|---|---|---|
| C2A-01 / C2B-01 | ACCEPT | Independent configured issuer, subject, client, audience and actor profile; Keycloak is one lab provider, not a mandatory OpenRGD issuer. |
| C2A-02 / C2B-02 | ACCEPT | No mapping from provider login alone, no TOFU. Subject mapping is independently provisioned before comparing a claim. Provider actor kind derives from configured authenticated client profile, not a token-supplied role. |
| C2B-03 | ACCEPT first profile / HOLD wider | HUMAN_APPOINTMENT or WORKLOAD_SERVICE references unresolved; AGENT_RUNTIME only exact original Core-C SESSION_SCOPED records, null Life fields. No robot/Life binding or authority. |
| C2A-06 / C2B-04 | ACCEPT | Authentication, principal binding, resource policy, consent, lease and effect permission independent. Provider session != runtime/boot/session; revocation ACK != current authorization or cancellation. |
| C2A-07 | ACCEPT | No credentials, claims dumps, subject/session/cert data, or live mappings in portable RGD/public evidence. Even digests may correlate; private governed storage and retention required. |
| C2B-05 | ACCEPT / HOLD verification | Exact bytes and comparator result only; authenticated owner mapping, trust receipt, qualified time, current state, proof-of-holder and recovery belong to C.2C/D. |
| C2A-03/04/05/08 | ACCEPT boundaries / defer owner | Artifact, physical enrollment, accepted embodiment, Life/custody and legacy identifiers remain distinct; no new identifiers, role/activation cardinality, migration or physical thresholds here. |

## Field and proof mapping

| PERIPH projection input/output | Core C.2B claim or comparison input | Qualification / negative case |
|---|---|---|
| ExpectedIdentity.issuer / AuthenticatedIdentity.issuer | principal.issuer | Exact opaque bytes, no issuer URL normalization; foreign issuer denied. |
| ExpectedIdentity.subject (independently provisioned) / AuthenticatedIdentity.subject | principal.subject | Exact match, case sensitive. Unprovisioned subject stays HOLD even if token is authentic; never derive expected subject from token. |
| expected.actor_kind / view.actor_kind | principal.kind | Explicit human->HUMAN, workload->WORKLOAD, only for configured direct profiles; reject act/may_act, no workload as human appointment. |
| view.client_id, singleton view.audience | authentication_context.client_ref / audience_ref | No aliases, audience widening or inference of agent from client. |
| independent local profile_ref | authentication_context.profile_ref | Not a provider claim or chosen by the submitted mapping. |
| authenticated active access-token introspection + peer certificate confirmation (cnf) | no serialized field | Caller must independently authenticate endpoint and actual presenting peer; JSON or a constructed Python object is not proof. |
| view.scopes, issued_at, not_before, expires_at | no serialized field | Scope remains provider context, not RGD grant. Bounded UTC interval checked on each review invocation; no refresh/restamp or qualified clock assertion. |
| view.session | no serialized field | Human session required; optional workload session preserved. Never copy into RuntimeInstance.session_id or boot_id. |
| view.peer_thumbprint | no serialized field | Proof context stays private; not robot enrollment or identity proof from thumbprint alone. |
| independently supplied claim bytes and expected SHA-256 | PrincipalBindingClaim, binding_issuer_ref, proof_refs | Exact byte match only. Separate issuer and externally governed appointment/service/target proofs; refs and expected digest not verified receipts. |
| original Core-C AgentDescriptor/RuntimeInstance bytes | target AGENT_RUNTIME exact refs | Core comparator alone validates these; only SESSION_SCOPED, no Life, binding or activation. |
| durable checkpoint/ACK, observed inactive tracked token | none | Deny affected exact uses only through separately authorized mapping; no global subject/Life termination, complete issuer history, role cancellation or renewed authorization. |

## Review harness and proof limits

The dedicated lab calls actual PERIPH project_current then actual pinned Core compare_claim, never copies the comparator or schemas. Independently configured expected subject/profile/claim digest and synthetic records are review inputs; missing subject is a distinct HOLD. Results are MATCHED_DECLARATIONS_ONLY and all five verification/authority flags false. The harness is offline synthetic cross-owner evidence; it does not authenticate a network caller, issue credentials, resolve proofs, or persist an identity. Tests include unprovisioned workload, exact issuer/subject/client/audience/profile/holder/time substitution, inactive/impersonated token, revoked or altered claim, actual Core record binding and Life-bound rejection. No changes to existing auth code, operational wheel, package lock, contracts or broker. Core actual-provider CI is separately cited, not rerun by this lab.

## Next gates

D.2 RI independent release/lease checks and D.3 COG independent Work closure, all contributing evidence lifetimes, silence expiry, disconnect and late-result fencing; use reviewed provider-neutral semantics, not this harness as an endpoint. D.2/D.3 do not imply a PERIPH status grant or shared transport. Core C.2C/D must own trust receipts, issuer and current state/clock/rotation/recovery semantics before any actual enrollment or positive authority. IMU lifecycle and Pulse stable selector handoffs remain separate resource binding work. No service activation, device I/O, merge or deployment. GO candidate reconciliation and offline conformance; HOLD operational adoption.
