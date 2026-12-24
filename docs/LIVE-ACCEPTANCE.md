# Cloudflare: first disposable live acceptance

## Boundary and prerequisites
The Linux acceptance test uses actual stdio MCP and a loopback HTTP server, but **mocked Cloudflare**. macOS Keychain acceptance passed on the earlier baseline. Independent source/security review is still required before live credential enrollment. This runbook does not authorize provider setup, scope expansion, spending or DNS changes.

Internal review of the local path found a fixed HTTPS destination and GET method, exact zone binding, no redirects, disabled environment proxies, scoped session/role/attempt claims, encrypted token import, and allowlisted output. Remaining gates include same-user process trust and Keychain ACLs, request limits, dependency review, backup/rollback, logging/crash exposure and provider token-policy verification. It is not an independent audit.

## 1. Synthetic local proof
In a fresh source checkout with the macOS extra installed:
```sh
python -m unittest discover -s tests -v
python -m vault.demo
```
The local acceptance test proves Cloudflare role revocation does not revoke an unrelated synthetic permission; a subsequent whole-session revoke denies all calls. It uses synthetic credentials and an injected mock transport. No real provider network calls.

## 2. Provider authorization (after review)
Use a disposable owned zone (active or pending). A pending zone does not require changing nameservers. In the [Cloudflare token setup](https://developers.cloudflare.com/fundamentals/api/get-started/create-token/), choose a custom zone policy: only Zone Read, only the selected test zone, short provider-side expiry. Inspect the actual policy summary; successful GET does not prove least privilege. Do not use a global API key or broader permissions. Owner handles token generation/import privately. Do not paste the token in chat, command arguments, logs or this repo.

Create a fresh Keychain-backed vault, never reuse legacy dev-file state. Use private local owner enrollment per README. Import the token through the documented private file input (0600, remove the temporary file privately afterward), grant only the exact zone for 5 minutes and at most 2 reads. Keep the UI on loopback. No external tunnel needed for local validation.

## 3. Verify and stop
Use a scoped local MCP session and call cloudflare_zone_summary for the exact zone. Compare the returned status and paused value with the Cloudflare dashboard. Missing paused is unknown (`null`), not false. Malformed result or mismatched ID fails closed. Do not broaden permissions to fix rejected responses. Confirm stopping the Cloudflare role denies a new read; confirm a separate synthetic role remains usable; revoke the session. Separately revoke the provider token in the dashboard and verify its removal or inactive state. Do not claim revocation cancels in-flight operations.

## Receipt (sanitized)
- UTC and source commit; platform, client and transport.
- Opaque test-asset label, result status, dashboard match, request ID kept privately.
- Wrong-zone denial, role stop acknowledged and next call denied, other role still permitted.
- Whole-session revoke and provider-side credential cleanup.
- Distinguish untested, failed, succeeded, and unconfirmed.

No ChatGPT v0.9 transport, phone control, real provider result, or production readiness is implied by the local test. No actual provider token has been created or imported for this acceptance.
