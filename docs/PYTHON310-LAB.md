# PERIPH — CPython 3.10 / Ubuntu 22.04 source-lab profile

Candidate only. No change to accepted 0.1.0-alpha.1 distribution, Python 3.12 wheel metadata, runtime lock, broker or existing wire contracts. No service, listener, deployment or physical approval.

The host inventory indicates that Ubuntu 22.04 / x86_64 / Python 3.10 with OpenSSL 3.0 can be a useful additional target profile. Distinguish process identity (host UID versus unprivileged container UID) from operator authentication. A missing broker socket is expected before commissioning. User-service lifetime (including linger), relay endpoint and supported identity provider require separate review. Never widen Docker/socket permissions merely to collect diagnostics.

## Compatibility discovery and separate lock

The 3.12 runtime lock's rpds-py 2026.9.1 wheel was unavailable for CPython 3.10 in discovery [46221727643](https://github.com/OpenRGD/rgd-periph/actions/runs/46221727643). A second download-only run [46221774199](https://github.com/OpenRGD/rgd-periph/actions/runs/46221774199) identified rpds-py 0.30.0 cp310 manylinux x86_64. The other seven package versions and wheel hashes match the existing lock. The separate lab lock records the exact observed SHA-256 values. This is a compatibility candidate, not automatic dependency downgrade or approval of the older dependency for production. Supply-chain/security review and supported packaging metadata remain distinct gates.

CI uses Ubuntu 22.04 with setup-python 3.10, a fresh venv, wheel-only hash-enforced install, pip check, and source tests in the exact candidate checkout. The normal and -O authorization/TLS suites use temporary certificates and local socketpairs; host/recovery tests use fake runners, temporary state and sockets, and synthetic data. Source and schema tests do not invoke real systemd, sensor readers or motor operations. The runner's Python patch version can differ from the actual robot's, so actual host testing is separate.

## Operator lab (no commissioning)

Use a new private temporary clone pinned to the reviewed commit and an isolated venv; no sudo, system interpreter changes, package manager install or service actions. If venv creation fails, stop and report the diagnostic; do not silently use global pip. Download only hash-pinned wheels. No production allowlist, token, journal, certificate or container is read or changed. Run the authorization/transport tests, followed by mock-only host/recovery and conformance tests. Remove only the newly allocated lab directory afterward. Record test results and interpreter/OpenSSL versions, not actual host identities or secrets, in the public owner tracker.

Even a full PASS is software compatibility on that host, not a new supported release wheel, real operator identity, live broker integration, physical sensor observation or commissioning. Real transport, authorization enforcement and cutover remain separate 0.3C/D gates.
