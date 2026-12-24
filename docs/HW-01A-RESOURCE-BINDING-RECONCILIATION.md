# PERIPH-HW-01A — Universal Resource & Binding Reconciliation

24 December 2026 · offline source/design candidate, independent of E.3C.4B. Base `7741790b65da1ebbd3ee1127162ab98bc89e4300`. [ROADMAP-02](https://github.com/OpenRGD/rgd-periph/issues/2#issuecomment-8013463718), [HW-D01–08](https://github.com/OpenRGD/rgd-periph/issues/2#issuecomment-7456978290), [HW-D09/UI](https://github.com/OpenRGD/rgd-periph/issues/2#issuecomment-7457062839). [Exact documentary matrix](hw-01a-resource-binding-review-2026-12-24.json). No new schema, device discovery, driver, runtime, registry, permission, operational acceptance or private identifiers. Dispositions below are PERIPH candidate review, not external owner acceptance.

## 1. Inspected owner sources and limitations

- **P-DESC** — [contracts/console/v1/peripheral-descriptor.v0.1-candidate.schema.json](https://github.com/OpenRGD/rgd-periph/blob/7741790b65da1ebbd3ee1127162ab98bc89e4300/contracts/console/v1/peripheral-descriptor.v0.1-candidate.schema.json), blob `84ba411243c08ebbf06a0de22759d913d40ed6ec`.
- **P-ALLOW** — [contracts/console/v1/peripheral-host-allowlist.v0.1-candidate.schema.json](https://github.com/OpenRGD/rgd-periph/blob/7741790b65da1ebbd3ee1127162ab98bc89e4300/contracts/console/v1/peripheral-host-allowlist.v0.1-candidate.schema.json), blob `bdf69f984d08021bb5101e8f7f790bf1ba143aaa`.
- **P-STATUS** — [contracts/console/v1/peripheral-status.v0.1-candidate.schema.json](https://github.com/OpenRGD/rgd-periph/blob/7741790b65da1ebbd3ee1127162ab98bc89e4300/contracts/console/v1/peripheral-status.v0.1-candidate.schema.json), blob `ec083ccec48ba47c1d9726480bac149ca6fb3e3c`.
- **P-INTENT** — [contracts/authorization/v0.1-candidate/intent.schema.json](https://github.com/OpenRGD/rgd-periph/blob/7741790b65da1ebbd3ee1127162ab98bc89e4300/contracts/authorization/v0.1-candidate/intent.schema.json), blob `c01a1585c642cc18e74991c84decb63b35dc2ae4`.
- **P-HOST** — [services/peripheral-manager/host_broker.py](https://github.com/OpenRGD/rgd-periph/blob/7741790b65da1ebbd3ee1127162ab98bc89e4300/services/peripheral-manager/host_broker.py), blob `1f50197c5b9855e587430c21f1120d521fc2927c`.
- **P-CORE** — [crates/periph-core/src/lib.rs](https://github.com/OpenRGD/rgd-periph/blob/7741790b65da1ebbd3ee1127162ab98bc89e4300/crates/periph-core/src/lib.rs), blob `f7e88354777029050789888c5d0b58ac35e6fb2a`.
- **P-PKG** — [packaging/module-manifest.candidate.json](https://github.com/OpenRGD/rgd-periph/blob/7741790b65da1ebbd3ee1127162ab98bc89e4300/packaging/module-manifest.candidate.json), blob `f55f090d8523eb265ecb5a28ec14ceb9b426a9b0`.
- **VOICE-ADR** — [docs/ADR-AUDIO-PERIPHERAL-OWNERSHIP-v0.1.md](https://github.com/OpenRGD/rgd-voice/blob/23e93d4b722848f7f35fc02889cc642c778bd74f/docs/ADR-AUDIO-PERIPHERAL-OWNERSHIP-v0.1.md), blob `fb01f6603410beb731d3b6c80a088782565c62a1`.
- **VOICE-CORE** — [rgd_voice_lab/core.py](https://github.com/OpenRGD/rgd-voice/blob/5e8a1ceeb433227d437a0db00c0e2c2c155e2555/rgd_voice_lab/core.py), blob `c53ff60450f30ea663ed7230b9a2d8690268a8e8`.
- **PULSE-BIND** — [crates/pulse-bridge/src/chronoscope_binding.rs](https://github.com/OpenRGD/rgd-pulse/blob/b8ea976281c17519e05bb2e2b5bf4cbbc91063ac/crates/pulse-bridge/src/chronoscope_binding.rs), blob `4c90ec096a722491905271a9cf567cafee52ab33`.
- **PULSE-RETURN** — [docs/handoffs/PULSE-TO-PERIPH-HARDWARE-IDENTITY-01.md](https://github.com/OpenRGD/rgd-pulse/blob/b8ea976281c17519e05bb2e2b5bf4cbbc91063ac/docs/handoffs/PULSE-TO-PERIPH-HARDWARE-IDENTITY-01.md), blob `a3979233ce4afe9f57d62b6345831ba643dee1b8`.
- **IMU-030A** — [owner evidence](https://github.com/OpenRGD/rgd-periph/pull/3#issuecomment-7318188154): owner handoff; private wheel/entrypoint and actual host binding not independently inspected.
- **PULSE-16** — [owner evidence](https://github.com/OpenRGD/rgd-pulse/pull/16): operator-reported local physical match/relocation/regression; not PERIPH enrollment.
- **RI-O03** — [owner evidence](https://github.com/OpenRGD/rgd-reality-ingress/issues/6#issuecomment-8011984172): historical call chain only; selected source bytes and native observation receipt pending.
- **CAL-31** — [owner evidence](https://github.com/OpenRGD/rgd-calibration/pull/31): exact 863b840b9988523840ce7ac76beefdc3d4306dc2 negative owner exchange; positive joint/encoder HOLD.
- **EVOL-39** — [owner evidence](https://github.com/OpenRGD/openrgd/pull/39): 4a14e72e0642d4a9345641f5aad70893daf20e8a candidate exact association/applicability, no authenticated enrollment.
- **MANAGER-5** — [owner evidence](https://github.com/OpenRGD/rgd-module-manager/pull/5): acd89eb774e0223ce82df487902918bf9f06294b read-only candidate consolidated; package install is not lifecycle.
- **CORE-87** — [owner evidence](https://github.com/OpenRGD/openrgd/pull/87): holder possession only; no appointment or current hardware authority.
- **CONSOLE-41** — [owner evidence](https://github.com/OpenRGD/rgd-console/pull/41): separate operator approval design; not live resource inventory or hardware authority.
- **WAM-OPTIONAL** — [owner evidence](https://github.com/OpenRGD/rgd-periph/pull/3#issuecomment-7600486507): optional interoperability only.

The old descriptor mandates at least one stream, sensor categories and observation/acquisition capabilities; microphone/usb_audio/privacy_sensitive_media are representable, output-only display/audio, Bluetooth audio and PCM format are not. Nominal observation rate is capped at 1000 Hz, not PCM frequency. The rootless broker checks legacy by-path and VID/PID, not stable device serial; its service lock and same-UID socket are not external authority. Status is already independent across presence, lifecycle, freshness and controls; keep all seven historical schemas and Rust/host behavior unchanged.

Pulse's inspected private-binding parser validates a local logical association and builds a by-id selector; its historical physical relocation/regression is operator evidence, not cryptographic device identity. A by-id path is not a valid value for the existing by-path field. Do not force a display into fabricated sensor streams. Voice's inspected endpoints() filters monitor names, select_endpoint() refuses a missing explicit endpoint but otherwise uses token/first-available fallback; that remains local/unmanaged and is unacceptable in a future managed path. Actual Voice capture/playback remain owner-local; no new discovery or media receipt. IMU-030A is an owner request, not newly inspected private wheel or host source. Native O03 remains unknown pending its existing producer receipt. No new reader or raw hardware access.

## 2. Reviewed matrix

| ID | Resource | Local review | Main limitation |
|---|---|---|---|
| HW-R01 | legacy USB serial acquisition | CHANGE / HOLD operational | Typed topology vs stable serial selector; proof of actual exclusive owner and exact binding |
| HW-R02 | Pulse display CDC | CHANGE / HOLD operational | Versioned by-id selector, output-only/resource roles, conflict and explicit rebind; not a credential |
| HW-R03 | IMU acquisition | CHANGE / HOLD operational | Private artifact/entrypoint and owner evidence; managed packaging and no competing unit |
| HW-R04 | audio capture input | CHANGE / HOLD operational | Managed path must replace default/brand/first-match fallback with reviewed endpoint; capture consent and lease |
| HW-R05 | audio playback output | CHANGE / HOLD operational | Independent playback authorization, queue/revocation/disconnect/no-auto-resume, no implicit profile switch |
| HW-R06 | camera and other sensor profile | HOLD / HOLD operational | No source/adapter receipt or actual hardware identity supplied |
| HW-R07 | native joint/encoder / SO-101 | HOLD / HOLD operational | O03 private source receipt, original/normalized representation, time and owner binding; no read/open/PREARM |
| HW-R08 | artifact and lifecycle binding | ACCEPT / HOLD operational | Supported Python/service registration, current authority, process isolation and actual private owner proof |
| HW-R09 | Console / optional consumer | ACCEPT / HOLD operational | Versioned projection after HW-01B; actual authorized interaction separate |

Each machine-readable row retains separate selector, logical binding, group/endpoint, lifecycle owner, domain owner and operational status. It is an audit inventory, not a second registry or new wire contract. ACCEPT means architectural disposition only, CHANGE means a new contract is needed, HOLD means evidence is insufficient. Every row is operational HOLD.

## 3. Candidate semantic decisions for HW-01B

- **HW-A01 — Observation vs identity:** observation is a bounded host-reported fact with source, time/uncertainty, adapter and generation. Logical peripheral ID is independently assigned under robot/host scope. Selector is typed private resolution evidence, not a credential. Preserve explicit unresolved/ambiguous/unsupported/stale/absent. No auto-enrollment, auto-rebind or first/default/brand matching.
- **HW-A02 — Binding and applicability:** separately version approved binding revision, observed selector, logical resource, group, endpoint role, artifact/entrypoint and current endpoint generation. Bind exact Core scope and EVOL applicability where appropriate. Accessory change is not automatically a Life or AsBuilt transition. Old session invalid on relevant rebind/hotplug/change; require explicit re-admission. Do not publish raw serial, address, host path or UID.
- **HW-A03 — Resource ownership:** one accountable acquisition/lifecycle owner and explicit conflict group, not one central data plane. Manager owns package installation/receipt; PERIPH governs resource admission/lifecycle; specialist owners implement drivers/effects. No second supervisor, broker, duplicate open, implicit install->activate or old installer. Keep existing unmanaged path explicitly marked; managed path fails closed and never silently falls back.
- **HW-A04 — Endpoint roles:** distinguish sensor acquisition, read-only consumer, media capture, playback and non-actuating display. Device can expose several roles in a single group. Audio physical/virtual/monitor and input/output separate; declared, independently qualified and negotiated formats distinct. Capture consent and playback authority independent. Resource admission does not authorize actuator effects, motors or emergency safety. Keep specialist real-time interlocks independently available.
- **HW-A05 — Authority and visibility:** separate discovered/bound/available/authorized/admitted/outcome, with exact owner-specific lease and terminal rules. Status/read cannot capture/play/start or grant access. Core holder proof is not appointment; Manager installation approval is not hardware grant. Console and optional WAM consume redacted owner projections only; WAM has no mandatory runtime dependency. RI owns evidence/release, COG Work, CAL metrology, Chronograf qualified time.
- **HW-A06 — Contract-first review:** preserve original schema IDs and frozen consumers. HW-01B should propose new versioned inert resource/endpoint/group, discovery/selector, binding/revision, capability/status and lease/session/outcome profiles; no positive operational path. Distinguish legacy compatibility from new native profiles, no relabel/field overloading. HW-01C specializes audio only after reviewed contracts, HW-01UI.A consumes the same passive projection. Exact independent owner review before schema promotion.

## 4. Owner returns required

| Owner | Requested disposition |
|---|---|
| Pulse | Confirm selector uniqueness/interface, output-only group and no competing unit; review HW-A01–03 |
| IMU | Exact private wheel/entrypoint and existing exclusive acquisition/lifecycle owner; HW-A02/03 |
| Voice | Capture/playback role, consent, format and migration/no-fallback; HW-A04–06 |
| Core/EVOL | Exact association, holder/current scope, accessory applicability; no identity alias |
| Manager/Registry | Python/service distribution and exact install receipt; no activation |
| RI/CAL | Existing native O03 receipt and evidence/metrology boundaries; no second reader |
| Console | Passive owner projection, independent authority and no raw selector |
| Somatic/HAL | Confirm separate effect/safety owner before actuator profile |
  
Prior owner handoffs are evidence inputs, not new signatures. New returns are pending. Scope requests do not block P0 security work, and P0 does not block this design review.

## 5. Documentary acceptance

Verify the matrix references exact inspected local blobs, all nine rows are complete, all twelve negative design cases have a defined fail-closed expectation, and source delta contains only this document, the inventory and the dedicated documentary guard. No source/schema/runtime file changes. Negative cases are design requirements, not executed device/adapter tests. Both leaves and all ten gates HOLD. HW-01B is a follow-up conditional on owner review, not a schema change in this PR. No device action, host access, deployment or merge.
