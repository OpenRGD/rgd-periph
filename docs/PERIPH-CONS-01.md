# PERIPH-CONS-01 — Source and Evidence Consolidation

24 December 2026 · candidate source intake only. Maintainer resumed the paused roadmap and asked to close existing PR work before further milestones. [Single master tracker](https://github.com/OpenRGD/rgd-periph/issues/2). No new feature, normative contract, authority, release or operational acceptance. The proposed source intake preserves all 30 historical commits and the exact stack tip `bc898bf45f85ba5d77b0e0d9c34dff777a6f48e3` on main `a36c2d7c42b0bb3f4b2e4c78b42b999be0fac6cd`. Main has 50 blobs; the tip has 156; all 106 changes are additions. Do not squash/rebase away exact historical ancestry, retarget frozen PRs to moving bases, or delete historical branches. Keep draft until complete integrated CI and explicit source-only merge decision; then retire historical PRs only after verified main ancestry and source parity. No deployment.

## Historical review

[Exact inventory](periph-cons-01-source-inventory-2026-12-24.json) records all ten open draft PRs, exact bases/heads and 33 final successful historical workflow runs rechecked. They are evidence for their exact heads, not current reruns or normative conformance.

| PR | Scope | Historical workflow outcome |
|---|---|---|
| [#3](https://github.com/OpenRGD/rgd-periph/pull/3) | Authorization/identity/revocation & Core D.1 | 6/6 SUCCESS |
| [#4](https://github.com/OpenRGD/rgd-periph/pull/4) | RI stored release | 3/3 SUCCESS |
| [#5](https://github.com/OpenRGD/rgd-periph/pull/5) | COG Work | 3/3 SUCCESS |
| [#6](https://github.com/OpenRGD/rgd-periph/pull/6) | E.1 Common security | 3/3 SUCCESS |
| [#7](https://github.com/OpenRGD/rgd-periph/pull/7) | E.2 Cross-owner review | 3/3 SUCCESS |
| [#8](https://github.com/OpenRGD/rgd-periph/pull/8) | E.3A Interface inventory | 3/3 SUCCESS |
| [#9](https://github.com/OpenRGD/rgd-periph/pull/9) | E.3B Portable design | 3/3 SUCCESS |
| [#10](https://github.com/OpenRGD/rgd-periph/pull/10) | E.3C.1 I/O characterization | 3/3 SUCCESS |
| [#11](https://github.com/OpenRGD/rgd-periph/pull/11) | E.3C.2 Persistence characterization | 3/3 SUCCESS |
| [#12](https://github.com/OpenRGD/rgd-periph/pull/12) | E.3C.3 Cross-language trace | 3/3 SUCCESS |

### Why reconcile CI rather than merge ten PRs

Ten historical workflows have exact additive/parent/source guards. Their tests must execute their own original milestone commits, not the cumulative main-target head. Change only the displayed workflow name, first repository checkout ref, and a descriptive comment in each of those ten YAML files. Preserve all original guard logic, tests, external checkouts, triggers, locks and schemas. Historical workflow bytes remain recoverable in the source history. The three broad authorization / Python 3.10 / actual Keycloak workflows and Standalone remain unchanged and test the integrated tree. A new read-only integrated tree guard verifies exact historic ancestry, modes/blob identities, 106 additions, only the ten permitted workflow adaptations, all prior runtime/contract/test/docs bytes, all gates and candidate flags. The guard applies to this intake and its exact post-merge tree; future intentional changes require explicit successor review and changed-source tests. A historical replay green check does not qualify a changed implementation. No dynamic repin, new package, dependency, runtime or authority.

## Owner disposition, not blanket acceptance

- Core [#65 owner response](https://github.com/OpenRGD/rgd-periph/pull/11#issuecomment-7457161086) accepts exact characterization, CHANGE owner short-write/cleanup checks; [#75](https://github.com/OpenRGD/openrgd/pull/75) exact 811fcfb53a65542a1e4b02b7fd97d82260a171df has actual candidate owner remediation, not PERIPH remediation. Core #87 independent holder proof exact 77b433617e662402c4b16c1734f73ee9223f69f3 5/5 workflow SUCCESS; result HOLDER_KEY_POSSESSION_ONLY, not appointment or permission. Keep original E.3C.2 pins, 28 observed divergence rows, owner state/pin semantics, no new shared store. Later owner-specific remediation and fresh independent parity needed.
- RI [#22 return](https://github.com/OpenRGD/rgd-periph/pull/4#issuecomment-7892011728) followed by [#24 exact](https://github.com/OpenRGD/rgd-reality-ingress/pull/24) receiver-order correction and [#25](https://github.com/OpenRGD/rgd-reality-ingress/pull/25) integrated source; historical CHANGE and corrected CHR ACCEPT retained; RI main 4f46a27d2ddb55a24a41a5bc8728d753e1de33aa after [#30](https://github.com/OpenRGD/rgd-reality-ingress/pull/30). RI #29 exact bfe9e36d8f7878bbc8facf023e28a13d83ce5583 16/16 workflows SUCCESS, independent adoption still open. Preserve old #4 stored and #5 synthetic Work profiles. D.2B/D.3B actual independent new-profile conformance, UTC precision, actual current scope, B.4 transport and B.5 remain separate. No silent repin.
- RI native O03 [historical producer review](https://github.com/OpenRGD/rgd-periph/pull/7#issuecomment-8011992119): exact installed source/native data/owner receipt not supplied. HOLD. No duplicate SO-101 reader, driver, access or acquisition.
- [WAM-ARCH-01](https://github.com/OpenRGD/rgd-periph/pull/3#issuecomment-7600486507) supersedes mandatory-unblock request. Native WAM must operate without PERIPH/OpenRGD runtime/provider/broker. Any optional adapter separately reviewed; no new dependency, fallback or grant.
- [CONSOLE-028A.3B.4-PERIPH](https://github.com/OpenRGD/rgd-periph/issues/2#issuecomment-8011837353) remains conditional design / isolated integration only. Owner-specific operation ABIs, independent human admission, no Console authority, no live hardware, no actual grant. HW-01/HW-D09/UI remain planned, not source implemented by this stack.

## Remaining work and closure policy

E.3C.1 is characterization 44 PASS /20 FAIL /32 UNSUPPORTED /4 UNOBSERVABLE per 100 rows; E.3C.2 44/28/40/8 per 120 rows; E.3C.3 320/320 trace comparisons, not Rust OS parity. Both leaves and ten operational gates HOLD. Source closure of #3–#12 means the evidence and candidate implementations are retained in a consolidated baseline, not that those open limitations are resolved. Existing candidate scope and owner references are immutable in this intake. No E.3D package, E.4 operational acceptance, C.4C/D/E, host/legacy migration, current operator/holder/witness, qualified time, RI live/COG, hardware/audio/UI commissioning or permission. After source-intake acceptance, review existing PERIPH write-progress/cleanup and I/O deadline differences and successor Core/RI owner interfaces before expanding functionality. HW-01A can be planned after consolidation without bypassing those gates.

## Acceptance

New integrated guard checks the exact 50/156 tree counts, original main files, 30-commit ancestry and stage pins, ten deterministic historical workflow adaptations, the exact four new review paths, no other delta and frozen gates; executes on Python 3.10 and 3.12 normal/-O. Re-run actual hosted historical workflows at the reviewed historical pins and broad current-tree suites on consolidated head; confirm source artifact/wheel provenance and no runtime promotion. Report actual CI results and any runner failure; do not infer acceptance from the presence of a workflow. No merge or closure of original PRs before that decision. No hardware, host, release, grant, deployment or new roadmap milestone in this source-only consolidation.
