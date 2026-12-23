# PERIPH-0.3C.4B.2E.3C.1 — Independent I/O Implementation Parity

2026-12-02 · **source-lab characterization / non-normative / no extraction or operational acceptance**. Parent [E.3B #9](https://github.com/OpenRGD/rgd-periph/pull/9) exact f63436682dcadc9874d72a373b546570945a51ba. All three previous workflows SUCCESS. Preserve 34 original LEAF-IO vectors, all 30 FILE vectors, both HOLD leaves and ten HOLD gates. No original owner file changed. [Expected characterization and exact pins](io-parity-baseline-2026-12-02.json).

Core [#59 owner return](https://github.com/OpenRGD/rgd-periph/pull/9#issuecomment-7349011722) confirms retained signed checkpoint replay is not a transport ACK, authenticated source or resource grant. CAL [#29 return](https://github.com/OpenRGD/rgd-periph/pull/9#issuecomment-7349108682) requires already-admitted native passive observation and no extra reader/transport/lease. These are boundary inputs, not new I/O implementations or joint approval. Manager #5 remains at acd89eb774e0223ce82df487902918bf9f06294b; actual Core EXT service ABI at 9c313230fd16ab660f5d191d2379494cd1f706fc. RI #19 still synthetic local logical port; D.2B/D.3B, Core current/witness/holder, Chronograf D03, B.4 and all physical gates stay HOLD.

## 1. Scope and classification

Import the original PERIPH authorization transport/revocation/host functions and original Manager transport through its actual pinned Core contract dependencies. No copied algorithms, stubbed schema modules, changed owner functions or replacement I/O implementation. Only test stream and monotonic-clock dependencies are injected for deterministic fault observations; real socketpair tests separately exercise actual local sockets. No credentials, device paths, systemd, network service, acquisition or host installation. No claim that every outer protocol or owner accepts these leaf semantics.

- PASS: actual observation matches applicable expected classification, exact returned bytes and confirmed progress/call count where visible.
- FAIL: actual behavior differs from proposed vector at the reviewed seam. This is a characterization, not a finding of an exploitable operational vulnerability. Some cases intentionally violate the underlying adapter contract.
- UNSUPPORTED: original interface cannot represent this request (e.g. independent size limit, canonical decimal signed-63 ticks, generic raw write at a read-only seam).
- UNOBSERVABLE: the operation can be exercised but the original result cannot establish an expected fact, notably per-byte write progress on sendall failure. Never treat as PASS.

CI must reproduce declared baseline classifications, including FAIL. A green characterization job means the differences were reproduced and no evidence was silently changed, not LEAF-IO conformance. Future improvements need a reviewed successor baseline, not relabeling these results.

## 2. Exact-read adapters

Apply all 34 frozen vectors independently to actual revocation_delivery._read_exact(stream,count,deadline) and Manager transport.exact(conn,size,end). The raw helper does not accept a separate limit; IO-05/07 cannot prove a cap at this seam (outer framing limits are tested separately). IO-09/30/31 decimal syntax and exact signed-63 nanosecond boundary cannot be represented faithfully by their float-second clock API. All eleven WRITE vectors have no raw exact-write method at this read seam. IO-03 tests successful exact count, not enforcement of a separate limit. The fault stream records actual recv attempts, valid confirmed byte prefixes, injected pre-call ticks and post-operation observations; it does not supply missing checks, return partial payload on error or synthesize the owner's result. Exact stable original exception codes map to typed observable outcomes; unexpected exceptions remain unclassified. The owner pins determine this scripted pre-call schedule, not a reusable timing harness for new implementations.

Expected per raw-read profile: 11 PASS, 7 FAIL, 16 UNSUPPORTED (34 rows). The baseline is intentionally reviewed before execution:
- IO-04 zero count returns empty success; IO-06 boolean count reaches the adapter instead of refusing before I/O.
- IO-14 last read completes at the deadline and IO-16 clock regression after final read return bytes without a post-check. IO-15 pre-next-call regression does not latch clock fault.
- IO-18 adversarial recv over-report returns too many bytes; IO-19 malformed non-bytes recv triggers unclassified TypeError. These latter two violate the ordinary socket recv contract; no real socket over-read exploit inferred.
- EOF, partial EOF, timeout, pre-next-call expiry, explicit interruption and I/O error are independently characterized; no automatic retry after error. No qualified clock or preemption claim.

## 3. Framed-write profiles (additional, not relabeled raw vectors)

Actual PERIPH review send_frame (LF), deny send (u32/canonical JSON), host send_frame (LF), Manager send (u32/half-close). Use the same small synthetic body where possible, exact independently expected frame bytes, not a real admitted application request. Eight profile-specific observations per owner: valid local send, pre-call expiry, exact-deadline completion, late completion, error, timeout, interruption, opaque sendall failure progress. SEND-03/04 deliberately require the proposed post-check: deny send already calls remaining after sendall; other three do not. Manager's half-close remains its own semantics; no false peer receipt or application success. Per-byte progress and possible delivery remain unobservable on failed sendall even at confirmed zero. No replacement loops or automatic retries.

Expected 32 framed-write rows: 22 PASS, 6 FAIL, 4 UNOBSERVABLE. Together with 68 raw-read rows, 100 characterization rows per interpreter invocation (44 PASS, 20 FAIL, 32 UNSUPPORTED, 4 UNOBSERVABLE). These expectations are prospective until actual CI evidence. They are separate from physical socket test counts and original TLS regressions.

## 4. Actual local I/O evidence

Use bounded real Unix socketpairs, actual original read/send/receive code, finite deadlines; explicit recv cap proxy to force fragmented real reads, partial EOF and silence timeout, actual frame round trips, owner length ceilings, manager trailing bytes vs deny multi-frame, same-UID socket peer observation. In a separate controlled failure inject a partial real send then raise OSError at the sendall boundary, verify prefix arrived and original sender did not retry. This is an induced fault, not a claim of real kernel delivery counts or actual remote cancellation. Bare socketpair tests do not authenticate a TLS or application principal. Rerun original 20 PERIPH revocation-delivery methods normal/-O, including actual TLS and durable ACK tests, with exact unchanged hash locks; Manager actual transport and pinned Core validator imported, original full Manager service suite not rerun here. Read-only owner CI previously passed. No backend deadline, cross-UID/container, actual process crash, distributed ordering, new wire format or safe power-loss proof. LEAF-FILE and Rust cross-language tests separate.

## 5. Next gates

E.3C.1 is acceptable as an engineering baseline if the actual results and real socket/retained tests reproduce, not as extraction approval. E.3C.2 actual persistence and process exits; E.3C.3 cross-language vectors. Request owner dispositions on explicit bound/type, exact monotonic representation, post-operation deadline and error classification; distinguish trusted OS contracts from adversarial adapters. Do not silently add validation to wrappers, force a common EOF rule, alter original host status/deny transport or Manager service, change dependency locks or force a runtime package. All ten previous gates and both leaves HOLD. No merge or deployment.
