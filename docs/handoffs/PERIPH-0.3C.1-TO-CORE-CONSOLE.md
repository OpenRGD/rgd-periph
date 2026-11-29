# PERIPH-0.3C.1 → Console / Core — restricted status boundary

Continuation of 0.3A/B; [design](../RESTRICTED-BROKER.md). GO for source/fixture review; HOLD for actual relay, operator enrollment, live Console status, lifecycle and commissioning.

- Candidate status request/response envelopes distinct from 0.3B review-only replies. Same scoped status intent, mTLS peer mapping, independent synthetic resolver. Actual owner Broker.process status is called only after audit admission. The client cannot forward legacy/raw lifecycle frames or select service/device paths; client also independently correlates nested owner response and expected service.
- Source_kind synthetic_lab, physical_observation=false, lineage_verified=false, grants_authority=false, actuation_enabled=false. The wrapper does not imply LIVE or verified physical identity; null status on denial/unavailable/audit failure; preserve quarantine/unknown when status is returned.
- C.1 audit sink is required but not durable (C.2); live revocation, atomic receipt consumption and legacy raw-path fencing (C.3) remain gates. Real external operator authority, production certificate/time/lineage lifecycle, topology and integration review not yet accepted. Do not add a new broker or activate a listener. Keep Console controls disabled and existing live IMU/WS/Pulse/RI independent.
- Existing accepted source/wheel and seven original schemas unchanged. New envelope is not a request to cut over the existing Console RC. Re-run source lab on exact candidate and review before commissioning.
