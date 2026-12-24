# Separate AI-agent security review: v0.9
2026-12-24 UTC. **NO-GO for real credentials pending remediation and retest.** Separate agent not involved in authoring; not professional audit/certification.

Revision `0e05b8b8af365ee1167f76860d3cd227c8dbcdf9`, 33 runtime/test blob hashes matched. Linux 42/42 independently passed. Real local MCP transport with mocked upstream. Eight concurrent one-read attempts produced exactly one mocked call; wrong-zone, revoked, unauthorized owner access and repeated request ID denied. Retirement prohibited ref reuse; mock token echo absent from response, INFO logs and database bytes. No real provider or credential accessed.

## Findings
- High, key lifecycle (core.py:49): simulated Keychain denial prevents restart but a running process with cached master key still claims operations. Require explicit broker lock/stop, trusted isolated process and actual Mac ACL/lock acceptance. Do not claim cancellation of already claimed requests or zeroization/TEE.
- High, operator error (cloudflare.py:31–40, analogous providers): dev-file stores provider credentials despite blocking live calls. Reject provider imports in dev-file; use injected synthetic backend for tests.
- Medium, filesystem (core.py:29–42,107): writable ancestor accepted, startup-only path checks. Require secure ancestry and deployment isolation, review substitutions and SQLite sidecars.
- Medium, resource bounds (api.py:32–42): unauthorized 1 MB synthetic request reached route auth; unbounded parse/response buffering. Authenticate before parser; bounded JSON and upstream response bodies, finite deadlines, rate/connection limits, denial/audit growth bounds.
- Medium, dependencies (pyproject.toml:6): allowed MCP versions below 1.30.0 and FastAPI 0.163.2 affected by published advisories ([MCP](https://github.com/advisories/GHSA-rwrf-2pqf-9j8j), [FastAPI](https://github.com/fastapi/fastapi/security/advisories/GHSA-f56c-v883-vx8r)). Exact installed Mac versions exceed these specific fixes; reviewer Linux environment does not. Pin and scan exact graph, including transitives, before enrollment.
- Architectural: restore of synthetic pre-revocation DB resurrected session and HMAC verified. Require fresh disposable state, no stale-state restoration, immediate issuer-side revoke; future external audit root and anti-rollback. In-flight operations, same-user process compromise and key zeroization remain explicit limitations.

## Acceptance
Remediate priority code findings and independently retest; verify actual Mac ACL/lock/restart and secure deployment. Only then consider a fresh disposable one-zone read-only, short-lived token; separately revoke provider token. Active real zone requires separate risk decision. No production credentials, public transport or cloud/TEE claims.
