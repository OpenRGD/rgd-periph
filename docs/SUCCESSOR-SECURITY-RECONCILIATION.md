# PERIPH E.3C.4C — Independent Successor Parity & Security Reconciliation

25 December 2026 · scoped comparative candidate, source lab only. Direct parent [#15](https://github.com/OpenRGD/rgd-periph/pull/15) `3d8e46d49bd06ae7731cc38334e193a6aa1affc9`. Keep #14/#15 original evidence and #16 independent. No production authorization, portable shared ABI, extraction, new provider, device, host, release or merge. This review does not modify owner implementations.

## Exact source lanes

| Lane | Commit | Evidence and scope |
|---|---|---|
| PERIPH | 3d8e46d49bd06ae7731cc38334e193a6aa1affc9 | #14 actual native owner writer and #15 bounded review/deny frames; current tree rerun |
| Manager | a9e43260151330b3ca5e742a18aef67e8f91ce30 | #9 exact source; shared transport blob 015627147568d5be4283cb70302366c8971cade6 is unchanged from #5 and main 81839a48a9943288db1c515ff9301867b09fda79 |
| Manager Core ABI | b06d556291883006d530590a12663059c510184e | Declared UPSTREAM_PINS in #9; import actual service contract, not a stub or new repin |
| Core | 627d19faa3fa590a905f10be482a66cff9dfc843 | [#88](https://github.com/OpenRGD/openrgd/pull/88), includes #75–84/#87; 5/5 owner workflows observed SUCCESS |
| Core's PERIPH dependencies | a17c841a21755aa3c72fc8a4d3137937b52137c8; 6950697e5f1cc785800db2f5d82b4d5036e358a8 | Original Core owner lab PERIPH import and frozen independent FILE observer, separately isolated; no dynamic update |

Existing #10 baseline 44/20/32/4 I/O and #11 baseline 44/28/40/8 FILE (PASS/FAIL/UNSUPPORTED/UNOBSERVABLE) remain immutable. New CI reuses the historical I/O observer only at unchanged Manager and legacy-host seams, current #15 tests at changed PERIPH seams, and Core's actual independent FILE observer at its original PERIPH pin with the #88 owner implementations. Re-run actual Core 71 write-fault and 94 crash methods in separate interpreter processes under its existing dependency profile. PERIPH FILE successor uses actual receiver/feed append/ACK APIs, native envelope. These are different profile sets; do not pool them into a single parity percentage. Historical classifications are not altered. Original #15 guard is routed to its exact historical pin, while dedicated successor CI exercises current tree. No cross-owner code imports at runtime.

## Comparative acceptance and open findings

| ID | Boundary | Expected observation / disposition |
|---|---|---|
| SC-01 | Native exact read (PERIPH) | 18 supported frozen vectors match, 16 unsupported; actual frame-local deadline and regression refusal; no decimal signed-63 tick ABI |
| SC-02 | Review LF and deny u32 send (PERIPH) | 14 expected frame observations match, 2 opaque-progress unobservable; late return refuses success without inferring rollback |
| SC-03 | Manager shared exact read | Same 11/7/16/0 expected at #9 unchanged shared seam; 7 historical differences remain. Inspect console_transport._read (blob b668eeadff10bec26c48339b8b37c70c154c026e) and operation_transport._read import (blob f1190676375771587d70bc438e4b516cb59ef72b); both depend on shared exact. No claim that observed leaf divergence escapes all outer checks/TLS shutdown. Owner CHANGE/REVIEW, no Manager patch in PERIPH. |
| SC-04 | Manager/legacy host framed send | 10/4/0/2 expected across two unchanged profiles. Legacy host LF read/send not hardened by #15. Do not edit shipped wheel or equate source lab with operational host acceptance. |
| SC-05 | Actual local sockets | Same real recv/send under injected observed late/regressed clock, no fabricated peer receipt. Manager EOF/half-close, PERIPH multi-frame deny and LF framing retained; actual same-UID is not operator identity. |
| SC-06 | PERIPH FILE | 13/2/13/2 per native owner profile, 3 profiles; FILE-02/14 full-write-or-fail intentional. Crash before replacement preserves old target; after replacement uncertainty is explicit. No independent external rollback anchor, no automatic stage adoption. |
| SC-07 | Core FILE | Actual #88 owner tests and original Core file comparison at its frozen observer expected 47/25/40/8 over 120 rows including historical PERIPH, not current PERIPH. Core verified reopen against separately known pins and cleanup is distinct from PERIPH native local reopen. Full leaf parity not claimed. |
| SC-08 | TLS handshake/termination and frame budget | Frame-local clock checks cannot prove monotonic continuity across a session or handshake, or hard preemption; outer transport/peer deadline qualification remains HOLD. No negative finding promoted to live vulnerability. |
| SC-09 | Holder/current authority | Core #87 proof of key possession and #88 recovery successor evidence are not appointment, current scope, exclusive physical ownership or operator presence. Manager [#9 owner review](https://github.com/OpenRGD/rgd-module-manager/pull/9#issuecomment-8027612097) reports input projection/refresh/role differences; retain its CHANGE/HOLD, no alias/truncation, no production mapping. |
| SC-10 | Denial and recovery | Core #81 independently ordered missed-denial replay with exact signed history and distinct receipts; PERIPH cumulative feed checkpoint/ACK is not the same proof or external anti-rollback anchor. Require independent source completeness, terminal floor, current scope, qualified clock, retention/privacy and lost-confirmation rules. |
| SC-11 | Rotation and clone conflict | Core #82–84/#88 preserve history/current independent witness and recovery evidence. PERIPH static pinned mTLS/config and durable local store do not establish adoption/retirement/authority across rebind. Keep HOLD; no automatic recovery or fallback. |
| SC-12 | Shared extraction | Current implementations intentionally have distinct ownership, timing representations, framing, persistence/reopen and independent pin rules. Recommend NO-EXTRACTION at E.3D absent demonstrable reviewed benefit and independent owner parity. Not the final E.3D decision; both leaves/all ten gates HOLD. |

SC-01–07 expectations are prospective until exact-head CI logs are checked. SC-08–12 are scoped source/document review, not runtime acceptance. A failure to reproduce an expected divergence is a changed observation requiring review, not permission to change frozen vectors.

## Required owner returns (explicit, independent)

- Core: review SC-06/07/09–11 against #75–88, distinguish local durable commit/ACK from independently reopened signed state, terminal-denial floor, current authority/witness/holder/appointment/rotation and offline bounds. Return ACCEPT/CHANGE/HOLD, exact pins and negative tests; distinguish existing owner research from normative consumer contract. No new issuer, shared store, repin or production authority.
- Module Manager: review SC-03/04/05/08/09 on exact #9 and main, shared exact/read/send and console/operation TLS outer boundaries incl. post-unwrap, invalid clock and size/type, EOF/half-close, uncertain delivery, no retries. Owner-local remediation or documented scoped exception; preserve operation ABI, role separation, install receipts and existing authority gates. Request new exact-head tests and no shared library by default.
- HW-01A #16 remains independent; no new external owner dispositions on PERIPH master tracker at review. HW-01B conditional on approved resource/binding semantics (Pulse, IMU, Voice, Core/EVOL, Manager/Registry, RI/CAL, Console, Somatic). No duplicate owner, no device access.

## Retained disposition

G-01 through G-10 and LEAF-IO/LEAF-FILE HOLD. No operator grant, current authority, actual identity admission, qualified time, host cutover, physical effect or accepted hardware profile from CI. E.3C.4C can be scoped comparative evidence PASS while owner acceptance remains HOLD. E.3D is a separate decision after the owner responses. C.4C/D/E and E.4 stay scoped and independent.
