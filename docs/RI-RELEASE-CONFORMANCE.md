# PERIPH C.4B.2D.2A — RI independent stored-access / revocation conformance

2026-12-01 · source-lab review only. D.2 live lease/release acceptance remains HOLD.

## Reviewed boundaries and exact inputs

- PERIPH D.1 #3 `47a27ab139922fe3dac774e8312cffa1a72a9f66`; all six workflow runs SUCCESS (standalone push second attempt; initial rustfmt failure retained). B.2C operator host PASS at a17c841.
- RI #15 `c11d1dde299bc27e3d5f05c8c9bef9a4451dd41c` is a design document only. Single decision register: https://github.com/OpenRGD/rgd-reality-ingress/pull/15#issuecomment-7253396248. Core #44 b1b52a0989060b1c6d3ef6f8f7445f5cc4f308bf D02/D03/D04 and PERIPH B.2C return accepted as design, operational HOLD.
- Actual RI A04 reader at successor #16 `bb8a48037bd309d739b66ca36132bb2e6b288b38`, evidence_access.py blob 42cf218b38b49083e2201e10fa2f33bba94ed6df; existing A03 source profile fixture and original A04 tests. This is a stored-evidence owner boundary, **not** the future volatile M2.1B.2 port.
- Actual PERIPH B.2C FeedStore, DeliveryReader and DurableFence; reuse TLSFixture ephemeral certificate generation. Dedicated synthetic RI review audience, no status-read intent, no reuse of PERIPH broker authorization or production mapping. Actual mTLS checkpoint exchange, durable ACK/confirmation and local persistence; source current-state check is a controllable fixture, not a real issuer.

## Why split D.2

Do not implement RI's volatile port inside PERIPH, reuse A04 as a stream subscription, or treat a locally generated stream simulator as independently owned implementation. D.2A tests real stored RI owner code and real PERIPH deny delivery together. D.2B must use the actual independently reviewed RI M2.1B.2 owner implementation once available, preserving the existing single proposal. No new RI schema, source acquisition, service, cross-repository runtime dependency or transport selection.

## Lab mapping and limits

The test operator manually creates one synthetic stored cognition channel through RI's existing owner API after explicit independent policy/consent. A separate exact synthetic grant-denial tuple is mapped to that channel by trusted lab code; successful checkpoint reconciliation alone creates no channel. Explicit synchronization pulls the actual authenticated deny checkpoint, then test-owner code calls the actual RI revoke API on a matching denial or reconciliation failure; unknown/failed upstream state invalidates the channel. The mapping is illustrative and neither a deployed adapter nor authenticated resource policy. No automated discovery, shared grant issuer, status grant expansion, production durable token mapping or positive authority from ACK. A separate test checks that appending a denial at the feed does NOT magically revoke a local RI channel before the owner processes it. No instantaneous remote detection, asynchronous cancellation, common atomicity, or recall of already returned bytes.

Use actual A04 for exact purpose and consent, opaque channel, local retention/lease expiry (including exact boundary and post-read expiry), bounded read budget and release of checked original bytes. Test lost ACK and explicit restart/reconcile without channel resurrection, independent grant denial vs unrelated denial, failure after prior READY, no unauthorized IO, no implicit positive grant. The test-local clock is synthetic and unqualified. A04 has no proactive expiry/silence event, live queue, delivery generation, or Work terminal signal. This lab checks denial **at the next stored read**, not live silence supervision; it never creates FRESH, an ObservationRef for unstored data, a new Life binding, verified time or effects.

## Remaining D.2B acceptance (RI owner first)

| Gate | Required independent evidence |
| --- | --- |
| B2-L0 | Actual owner accepted-pair seam with source original and Console-normalized record, immutable exact bytes and separate receipts; no polling/reconstruction or second source. |
| B2-L1 | Owner-reviewed finite stream lease with exact producer/source/session/host, recipient runtime/session/audience, purpose, policy/revision, payload consent, bounded rate/count/bytes and current fence; no status or A04 grant. |
| B2-L2 | Chronograf-reviewed original receipt relation and conservative deadline, no restamp, unknown/foreign boot/clock fails closed. |
| B2-L3 | NO_SAMPLE deadline supervision without injected data; actual terminal expiry/loss/revocation/context/generation change invalidates old channel, drops queue, rejects late bytes and never resumes on ACK/reconnect. |
| B2-L4 | Actual controlled pre/post release, buffered revocation/disconnect/timeout races, local linearization and limits, gaps/high-water preserved. No promise of remote atomic cancellation. |
| B2-L5 | COG owner independently closes existing Work and rejects late tickets/results; all contributing evidence lifetimes cover full Work window. D.3 distinct. |
| B2-L6 | M2.1B.4 owner-approved transport and isolated consumer, actual sandbox tests; operator physical trial independent. |

Request RI owner to coordinate B.2 and return exact source/test evidence in existing #15 register; keep original proposal head unchanged. D.2A GO only after CI, D.2B HOLD; no merge, deployment, runtime or permissions change.
