# PERIPH-0.3C.2 → Console / Core — durable audit and receipt ledger candidate

GO for offline source/fixture review; HOLD for live transport, operator authority, lifecycle and commissioning. [Architecture](../DURABLE-AUTHORIZATION-AUDIT.md).

- Local SQLite audit/receipt consumption committed before owner status; exact result and release decision recorded, bounded capacity with reserved completion slots, replay protection across continuous ledger lineage/reopen. Incomplete phases remain visible, never inferred/retried. Receipt ID is non-secret resolver-owned reference; synthetic only in current lab.
- No token/handle, certificate, raw status, policy or observation contents in the ledger. No new Console endpoint or audit UI. Release decision does not attest delivery or physical observation; digest chain not signed or rollback-proof.
- No changes to accepted broker/wheel or existing status contracts. Actual authority/revocation, cross-host and lineage semantics, all-entrypoint fencing, durable policy/receipt atomicity and retention remain C.3/host review. Keep controls disabled, existing read-only Console pin and IMU/RI/Pulse paths unchanged.
