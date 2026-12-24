# Independent v0.9 local-executor acceptance review

Status: **separate AI-agent review completed; remediation and synthetic isolation tests passed; real credentials NO-GO pending production identity/ACL gate**. See [review findings](INDEPENDENT-REVIEW-RESULTS.md). Not a professional audit or approval.

## Review target and evidence

- Source revision: `0e05b8b8af365ee1167f76860d3cd227c8dbcdf9`. Review exact deployed code and all adjacent shared components, not only the Cloudflare adapter.
- Mac runtime inventory (observed December 24, 2026): macOS 27.2.1 arm64, Python 3.14.0; mcp-vault 0.9.0, mcp 1.30.0, httpx 0.29.0, fastapi 0.168.4, uvicorn 0.58.0, cryptography 50.0.2, keyring 25.7.0, starlette 1.11.2, pydantic 2.14.4, PyJWT 2.15.1. Inventory is not an SBOM or vulnerability clearance.
- 42 tests passed on Linux and Mac; real local stdio MCP and loopback broker with mock upstream verified; temporary Keychain synthetic restart/deletion test passed. No real credential or provider request through Vault.
- Owner selected an active zone for a strictly read-only comparison; its existing CLI reports active/not paused. This is not disposable-zone proof or Vault-mediated proof. No DNS changes. Do not enroll a token for this active asset until independent review and explicit test-scope confirmation.

## Reviewer work
Use a separate test identity, fresh state and synthetic secrets. No access to owner accounts, production tokens, user machine or user data required.
- Trace credential intake, Keychain/ACLs, decrypt lifetime, logs, errors, crash files, filesystem ancestors and backups. Confirm denial and lock behaviors in running and new processes; clarify same-user trust and no TEE claim.
- Review broker owner/agent separation, request validation, origin and loopback binding, fixed upstream GET and exact selected asset, no redirect or environment proxy, minimal output, malformed responses, limits, concurrent claims and expiry.
- Test wrong asset, denied/revoked/expired role, replay and concurrent calls. Confirm independent service remains available after stopping Cloudflare; full session revoke denies new calls. Distinguish in-flight activity from new requests.
- Review dependency inventory against actual pinned/installed dependency graph and advisories; document unsupported or unreviewed components, severity, remediation and retest evidence.
- Test credential retirement vs upstream token revocation and audit rollback/truncation limitations. Review shared Meta/GitHub/SDK components for cross-service privilege or leaked secrets.

## Sign-off
Record reviewer, exact code revision, environment, test method, sanitized outcome, findings and retest status. Explicitly decide whether a disposable Zone Read token scoped to one asset with short expiry may be enrolled under the existing live-acceptance checklist. An active real zone needs a separate scope/risk decision. Unresolved credential disclosure, authorization or execution-boundary issues block enrollment. Report limitations; no production readiness claim.

## After review
Owner privately creates a fresh custom Zone policy: Zone Read only, exact test zone, short provider expiry. Inspect policy summary; avoid reusable CLI/global key, broad read templates, DNS permissions or any write. Fresh Keychain vault; five-minute/two-read grant. Run `cloudflare_zone_summary`, compare sanitized results with independent baseline, stop role, check next read denied, check unrelated synthetic role, revoke session and provider token. Record only opaque asset label and sanitized receipt. Remote ChatGPT tunnel remains a separate milestone.
