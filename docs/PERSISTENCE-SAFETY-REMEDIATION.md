# PERIPH E.3C.4A — Owner-local persistence safety remediation

Candidate only. Parent: `7741790b65da1ebbd3ee1127162ab98bc89e4300`. Historical #3–#12 source/CI evidence, frozen portable vectors and E.3C.2 characterization remain unchanged. Core #75 is a design reference, not a dependency, imported writer or authority.

## Scope and design

- The existing receiver revocation store and sender feed share the PERIPH-native canonical envelope. No schema, checkpoint, wire, clock, runtime wheel, host broker or dependency change.
- One checked unbuffered write must return the exact integer byte count. A short write is a fault, not a signal to continue or retry. Check private regular single-link file identity, size and exact bytes after file sync. Reopen the private staged name, validate identity and bytes, and revalidate the cooperating locked owner and the retained previous target before replacement. Directory sync and exact target readback precede owner in-memory acceptance.
- A failure faults the existing owner; old local state is not served from memory. Before replace the writer has not changed the target; a replace error is uncertain even if the syscall changed the name; directory-sync and post-sync readback failures remain distinct. Private exception attributes record phase/outcome and secondary close failure. No receipt is inferred from local bytes.
- No automatic unlink/adoption of abandoned staging names; successful replace consumes the name. Owner review/cleanup policy and persistent quota are not added here. Existing creation-only initialization and reopen checks remain fail closed. No new external anti-rollback anchor. Trusted cooperating same-UID owner and local Linux filesystem only; not a hostile writer, power-loss, remote filesystem, distributed revocation or production admission guarantee.
- The private atomic helper now requires the actual owner's previous state and owner check. The original owner failure regression forwards these new private keyword arguments; its assertions and historical exact source remain intact.

## Evidence obligations

Actual tests exercise receiver denial, sender append, sender ACK; count and readback faults; prior and lock mutation; stage collision/mode/link/substitution; primary/secondary close faults; create-only behavior; replacement uncertainty; actual child exits and reopening; real mTLS receiver-write and sender-ACK-write failures followed by explicit reconciliation. No device or listener.

Frozen FILE-01–30 are accounted for against all three owner-native paths, not a raw bytes ABI. Expected per profile 13 PASS, 2 FAIL (FILE-02 and FILE-14, deliberate full-write-or-fail rather than partial progress continuation), 13 UNSUPPORTED (raw payload/boolean preflight, stage deletion and caller-return fault interface), 2 UNOBSERVABLE (in-syscall crash, boundary cuts executed). Separate real preflight and close-failure tests do not inflate portable parity. These are prospective expected test results, not acceptance until exact-head CI. Original #11 44/28/40/8 characterization remains frozen, including Core's original writer. LEAF-FILE extraction and all operational gates HOLD.

Dedicated workflow checks exact diff and runs current-tree tests normal and optimized on Python 3.10/3.12 with retained locks. Broad current-tree authority, CP310, actual provider and Standalone regressions continue; historical Core identity workflow stays pinned. Full independent successor parity and cross-owner review belong to E.3C.4C; I/O remediation E.3C.4B remains separate. No merge, install, new privilege or activation.
