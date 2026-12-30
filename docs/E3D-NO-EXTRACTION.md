# PERIPH E.3D — NO-EXTRACTION decision and E.3C.4C.1 owner disposition

30 December 2026. **Decision: NO-EXTRACTION.** This is a scoped PERIPH architecture decision, not a normative common ABI, release, shared package qualification, or admission to operational use. Direct source parent [#17](https://github.com/OpenRGD/rgd-periph/pull/17) `0cc9163d7db2eef34a7ba4604122490d2b6f987a`. Preserve the entire original #17 comparison and its 900/900 test executions (including reproduction of divergences), 9/9 successful workflows and frozen #10/#11 evidence.

## Owner inputs and decision

- [Core/EVOL return](https://github.com/OpenRGD/rgd-periph/issues/2#issuecomment-8167910357): ACCEPT SC-06/07 as local evidence, SC-10 scoped delivery, SC-12 NO-EXTRACTION. CHANGE SC-09 and HW-A02 applicability. HOLD SC-11 adoption and all operational use.
- [Manager/Registry return](https://github.com/OpenRGD/rgd-periph/issues/2#issuecomment-8166806387): ACCEPT findings and NO-EXTRACTION; transport CHANGE implemented in separate [#10](https://github.com/OpenRGD/rgd-module-manager/pull/10) `ad995a0d1ec3681d185ced4aa0735e6477524b30` on main 81839a48a9943288db1c515ff9301867b09fda79. Owner CI 52401619222 2/2 successful; independent successor check remains separate. #9 retains original admission differences. HW-R08 ownership ACCEPT design, distribution CHANGE, registration/operation HOLD.
- [Core #86 joint return](https://github.com/OpenRGD/openrgd/issues/86#issuecomment-8167867293): reuse the existing IAS-03/B11–B13 owner register; no second appointment/admission workstream. Core #89 adds diagnostic comparison only, not an offline grant. No consumer pin change.

| Option | Disposition | Rationale |
|---|---|---|
| Extract common runtime transport/persistence package now | REJECT | Different framing, clock scopes, file envelopes, independent pins, recovery and authority contracts; incomplete parity and no demonstrated net benefit. |
| Keep owner-local implementations, shared versioned semantic invariants and conformance data | ACCEPT | Independent fault isolation, review and release; preserve stronger deliberate fail-closed behavior and explicit unsupported/unobservable cases. |
| Unreviewed code copying or new common issuer/store/authorizer | REJECT | Blurs custody, introduces coupling, obscures authoritative owner and invalidates exact historical evidence. |

Retain private owner code, protocol boundaries, dependency locks and deployment independence. Share test data, explicit profile-specific expectations and reproducible owner reports, not a mandatory runtime dependency. Reopen extraction only with a documented material benefit, independent scope parity, recovery/privacy evidence, version/migration/rollback design and separate owner decisions. No generic retry, shared state or clock authority.

## E.3C.4C.1 disposition (not operational closure)

| Point | PERIPH disposition |
|---|---|
| SC-01/02 | Original candidate evidence PASS on #17; frame-local bounds only. |
| SC-03/04/05/08 | Manager #10 owner remediation ACCEPT for independent testing; compare actual successor with unchanged vectors via PERIPH's existing post-read trace, exact typed error mapping, and real socket checks. Old Manager #9 and legacy host findings stay recorded. Re-run #10 owner budget tests separately at original dependencies; distinguish independent comparisons from repeated owner tests. No host qualification. |
| SC-06/07 | ACCEPT local evidence only. PERIPH native 13/2/13/2 each receiver, append, ACK; separate Core observer with historical PERIPH 47/25/40/8. No pooled parity. Preserve full-write-or-fail, uncertain replacement, no stage adoption; Core independently retained pins are not PERIPH local checkpoint/ACK. |
| SC-09 | CHANGE remains open: six material differences per actor (extra scope, foreign role, valid iat or exp change, added nbf, refresh); no authority bridge. Manager #10 is transport only. Resolve via the existing #86 / Manager #9 admission track with closed profile, singleton scope and audience, complete session/holder commitment, independent appointment/current denial, phase rechecks and fresh human review on material refresh. HOLD actual human/resource admission. |
| SC-10 | ACCEPT scoped deny-only cumulative delivery. Keep Core ordered signed history, independently selected source/witness and distinct receipts separate. Source completeness, external anti-rollback and independent time/authority HOLD; missing status blocks affected use; no positive replay. |
| SC-11 | HOLD adoption. Require signed succession and incident decisions, exact predecessor and target, independently verified current holder/custody and retirement/fencing; no transferable grant, session or approval. No offline privileged use. |
| SC-12 / E.3D | NO-EXTRACTION decision complete for design. LEAF-IO/FILE acceptance remains HOLD. |

Manager #10 independent verification is against its own source head and declared Core ABI `b06d556291883006d530590a12663059c510184e`, not an adoption or overlay onto #9. Frozen raw I/O observer was not designed to expose the intermediate post-read tick for IO-15, nor map all new typed errors. Reuse PERIPH's current ReadTrace to compare exact data, attempts, confirmed progress, and status; record the deliberate distinction from historical observer. Expected 18 supported matches/16 unsupported and 7 framed-send matches/1 unobservable; actual results must be recorded from CI, not inferred. No full timing or delivery proof from socket operations. Legacy host remediation remains a separate scoped packaging/owner decision.

## HW-01A return carried forward (no HW-01B schema yet)

Preserve #16 exact 9fe777ca3f9988c6dfad0cbe51088e2b8da3170e. Core/EVOL ACCEPT HW-A01/A03–06; HW-A02 CHANGE: distinguish detachable external accessory or route change (affected binding revision/generation, invalidation and explicit readmission, no automatic AsBuilt/Life transition) from actual accepted body slot/configuration changes (exact instance, slot, frame and affected revision; refer to EVOL even with same design root). Historical applicability needs accepted body, exact association, observation time, validity and supersession; uncertainty holds affected work; current head cannot fill a historical gap. Exact Core/EVOL reference comparison remains EXTERNAL_REVIEW_REQUIRED, not enrollment. CAL applicability and RI evidence remain independently owned.

Manager/Registry ACCEPT ownership separation for HW-R08. Existing legacy registry does not accept PERIPH source archive plus Python wheel/service combination. Coordinate with current distribution work, not a parallel registry or installer. Require reviewed artifact/platform/lock/entrypoint/isolation/provenance and independent admission; installation never authorizes activation. Pulse, IMU, Voice and remaining profile-specific owner returns still pending in PERIPH tracker at review; HW-01B remains gated for relevant scope.

## Retained gate register

Both LEAF-IO and LEAF-FILE HOLD. G-01, G-02, G-03, G-04, G-05, G-06, G-07, G-08, G-09, G-10 remain HOLD in their operational sense; G-07's documentary extraction decision does not qualify either leaf. All Core durability holds and A5-16–18 remain unchanged. No operational authority, live provider, host/device access, install, acquisition, movement, release, merge, or deployment. This PR adds only this record, an independent Manager successor test harness and its dedicated workflow. Existing PRs #14–17 and historical workflows untouched; base the draft on the exact #17 review branch to avoid rerunning historical exact-delta guards against a different scope. Retain all original branches and revalidate integrated source before any future merge.
