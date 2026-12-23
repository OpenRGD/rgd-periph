# PERIPH-0.3C.4B.2E.2 — Cross-owner security reconciliation

2026-12-01 · PERIPH owner candidate disposition, non-normative. Parent [E.1 #6](https://github.com/OpenRGD/rgd-periph/pull/6) exact `c4bdb8a16a8e48583a3aff606ac598b9332bc075`; all three E.1 runs now SUCCESS (46714153138, 46714152889, 46714137164). Preserve the previous dated registry and all ten HOLD gates. This is a versioned supplement, not a normative security ABI, joint sign-off or runtime implementation.

[Machine-readable decisions and exact evidence](cross-owner-security-review-2026-12-01.json). ACCEPT means PERIPH accepts a candidate design boundary; CHANGE means a proposed clarification/requirement; HOLD means no adoption. A received request/return is NOT agreement to this successor. Owners must independently respond. All operational decisions remain HOLD.

## 1. New evidence

- Core [#54](https://github.com/OpenRGD/openrgd/pull/54) exact b2deb6e20cc48d2b92957843395772069b71addb, [final CI](https://github.com/OpenRGD/openrgd/actions/runs/46714008361) SUCCESS: actual D.2 and D.1 characterization of old ACTIVE within TTL, unreceived denial, rollback of store and pin, split views and re-registration gap. PASS characterizes a limitation, not witness security.
- Core [#55](https://github.com/OpenRGD/openrgd/pull/55) exact 5b733b6dd41d7bf157c2675c6fd2defc53cd8d05, [final CI](https://github.com/OpenRGD/openrgd/actions/runs/46715888347) SUCCESS, not the earlier pending observation in its owner comment. Actual offline DSSE signature comparison, distinct independently pinned authority/witness response keys, role-specific challenges, exact lane/checkpoint/request commitment and exclusive deadline. The reviewer returns STATEMENTS_CONSISTENT_ONLY or explicit HOLD; no current source, durable witness, endpoint/requester/holder proof or grant.
- RI [#18](https://github.com/OpenRGD/rgd-reality-ingress/pull/18) exact fa5a48b5bad41041ccb110a55b990ea9a46d9650, [pair CI](https://github.com/OpenRGD/rgd-reality-ingress/actions/runs/46713646322) and all ten workflow runs SUCCESS. Actual sequential Console Router fixture and bounded supplied-pair comparison, no second normalizer. Private IMU #7 owner rehearsal CI success observed independently via authorized connection (metadata only; public registry/CI contains no private checkout/source or artifact). RI #16 stored and #17 live-design remain historical independent pins, not replaced by #18. No concurrent production capture, real ACK transport, live port, scope lease, clock qualification or physical coverage. Missing Console Cargo.lock at reviewed source remains an operational build gate.
- CAL #25 and #26 exact CI SUCCESS; signed readiness remains HOLD for actual approval, while #26 is nominal declarations/typed relationships, not physical measurements. EVOL #53 CI SUCCESS: derived local bitemporal review, canonical cutoff/access blocked. Manager #5 CI SUCCESS: actual same-UID read-only socket/CLI, no cross-UID/container authority or install/activation. Console #22 merge source separately reviewed; its owner acceptance for new hooks is not inferred. Chronograf issue #1 still lacks an applicable independent D03 qualification return. These supplement E.1; no consumer repin.

## 2. PERIPH dispositions for Core #54/#55

E2-01 ACCEPT A3A1-01..07 as design separation, scope, challenge, divergence, negative-evidence asymmetry, privacy and staged acceptance. Witness independently registers an opaque lane, observes authorized status and retains its own protected floor; cannot sign arbitrary supplied floor, author ACTIVE/REVOKED, certify a person/Life or authorize a resource. Independence requires governance and failure-domain review, not merely distinct keys.

E2-02 CHANGE/clarify integration: use distinct provisioned response roles, scoped unpredictable one-shot challenges, exact request and lane, verified signer/type, pre/post receiver deadline, independently qualified time where applicable; none mandates one wire profile. Core's 15 s signed/monotonic and PERIPH's 2 s synthetic checkpoint-window limits are separate lab values. Role-specific signed state responses are not PERIPH cumulative feed/ACK. Fresh matching signed responses can omit a newer existing denial; actual authenticated latest-state source and durable witness history/registration are required. No central per-observation witness lookup, cached permission, blind signing, cross-role key reuse or shared trust store. No reuse of Core private reviewer functions as stable ABI.

E2-03 CHANGE/clarify failure semantics:

| Observed state | PERIPH proposed treatment | Never infer |
| --- | --- | --- |
| UNKNOWN/unavailable/expired ACTIVE | Stop affected privileged use, protective HOLD; retain existing records | Revocation, termination, deletion, or unrelated denial |
| Valid exact terminal status evidence | Preserve scoped negative evidence without holder, independently verify mapping and ordered reconciliation before recording authoritative transition | Global subject/Life termination or fabricated grant denial |
| Gap, equivocation, terminal conflict, remote rollback/lag | Scoped HOLD and owner reconciliation; preserve minimal conflict evidence; no automatic winner | Complete remote history or commit of unreceived state |
| Matching current/witness/local statements | Diagnostic evidence consistency only | Positive authorization, complete freshness, consent or current holder |
| Receiver commit / ACK / confirmation | Exact scoped transport and persistence facts | Work closed, resource revoked globally, or authority granted |

PERIPH B.2C fail-closed and D.3A Work closure on missing current state are scoped protection, not proof of terminal identity status. Current callback failure must not append a fabricated signed denial. Keep independent emergency safety/reflex and explicitly authorized nonprivileged diagnostics separate; no bypass of a physical safety gate. No global kill switch, surveillance lookup, automatic erasure or silent re-enrollment. Review applicable access, retention, accountability and appeal with the responsible owner. Core 3A.3 durable witness, 3A.4 authenticated state and reconciliation, 3A.5 adversarial/privacy review, key/holder/recovery lifecycle remain independent HOLD.

## 3. Other-owner matrix

| ID | PERIPH disposition | Next owner evidence |
| --- | --- | --- |
| E2-04 ACCEPT | RI #18 supplied-pair lab; body/normalized commitment, scope and both ACKs, no invented time | IMU/Console actual production accepted-order capture, loss/ACK association, independent owner review |
| E2-05 HOLD | RI D.2B / B.2B–D live logical port, scoped lease, bounded loss/terminal fence | Actual owner release tests, count/bytes/slot limits, concurrency, no late release, parity on disabled/denied/full path |
| E2-06 HOLD | COG D.3B; D.3A actual synthetic Work conformance unchanged | Actual reviewed RI input, all evidence lifetimes, independent pre/post gate, closure/zero reservation and no late/cached output |
| E2-07 HOLD | Chronograf D03, CAL review and EVOL cutoff | Exact versioned qualified time relation, uncertainty and boot/domain, valid interval, explicit UNRESOLVED; no restamp |
| E2-08 CHANGE | CAL #25 readiness, no accepted approval | Actual authenticated holder/appointment, domain purpose/approval, exact scoped revocation and evidence applicability/commit |
| E2-09 HOLD | CAL #26 physical mapping | HAL/Body Adapter/PERIPH review exact device/actuator/encoder, coordinate/native counts/boot/firmware and non-actuating reference procedure; no physical action here |
| E2-10 ACCEPT | EVOL #53 historical vs current access | Authenticated History read/cutoff/snapshot and accepted context, no history existence leak or grant from past binding |
| E2-11 CHANGE | Manager/Console/PERIPH separate software installation vs sole acquisition owner | Independent reviewed wheel/receipt, stable selector, exact service/entrypoint, exclusive resource, explicit rollback, no same-UID authorization inference, no second supervisor |
| E2-12 HOLD | Common extraction and host activation | Owner returns and actual independent live conformance, transport isolation, current-state and qualified time, compatibility/recovery gates |

RI B.4 remains coordinated in the original [RI #15 register](https://github.com/OpenRGD/rgd-reality-ingress/pull/15#issuecomment-7253396248). Do not duplicate its decision register or port. RI owns release, COG owns Work, PERIPH reusable boundary/lifecycle, Core contract semantics, Chronograf qualification. Installation/provenance, hardware identity and domain approval are independent. CAL and EVOL do not acquire a common security runtime by this review. Module Manager's C.5A local socket does not authorize mutation, physical acquisition or a second broker. Preserve existing source/owner pins and runtime.

## 4. Acceptance of this increment

The public CI verifies exact source commits/blobs, predecessor E.1 registry and its HOLD gates, candidate flags, distinct evidence classes, return-status/decision mapping and additive scope. No runtime, signature, IMU private rehearsal, live transport or independent witness test is reexecuted by E.2. Historic CI conclusions were checked separately, not claimed as new executions. E.2 is complete as a PERIPH disposition once dedicated CI passes; joint owner confirmations remain open. E.3 extraction qualification remains gated. No shared package, new protocol, device access, install, merge or deployment.
