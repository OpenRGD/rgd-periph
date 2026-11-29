# PERIPH-0.3B → Console / Core — authenticated review transport candidate

Continuation of [0.3A](PERIPH-0.3A-TO-CORE-CONSOLE.md); see [transport design](../AUTHENTICATED-TRANSPORT.md). GO for offline review and fixture interoperability only. HOLD for listener/relay deployment, credential provisioning, live status, lifecycle controls and any physical operation.

- Candidate TLS 1.3 mTLS between trusted processes; verify chain, SAN, explicit peer mapping and exact intent binding at separate external authority. Do not treat TLS client identity as operator identity. Candidate resolver returns independently verified context, never deserializes a client context; lab uses synthetic one-use handles, not production credentials.
- Two new review envelopes narrow 0.3A intent to status metadata. Response is only correlated non-authoritative eligibility, not an observed status. Actual Console client continues to consume the accepted extraction pin and existing schemas; no new runtime dependency or migration now.
- Review the authenticated backend/gateway pattern, supported session authority and receiver-qualified clock/lineage with owners. No browser direct access, socket mount, weak UID policy, extra broker or new privileges. Actual broker-side authz/enforcement and legacy bypass closure belong to 0.3C.
- Paky-01 read-only environment inventory may inform topology, but is not transport or commissioning acceptance. Do not publish private host output or credentials.
