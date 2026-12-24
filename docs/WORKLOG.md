# Development worklog (UTC)

Append at meaningful checkpoints. Source commits are linked where known; old entries are retained. This is a technical history, not a place for secrets, raw logs or private context.

## 2026-12-24 14:00 — live test preparation
- Existing provider CLI confirmed owner-selected active zone is active/not paused as a comparison baseline; no DNS changes or token enrollment. This is not a disposable zone or a Vault-mediated read.
- Added independent review packet with exact revision, observed runtime inventory, scope, required evidence and sign-off gate. Real credentials remain blocked until review.

## 2026-12-24 10:26 — macOS revalidation
- [0e05b8b](https://github.com/crabfish-dev/mcp-vault/commit/0e05b8b8af365ee1167f76860d3cd227c8dbcdf9) synced into the clean local v0.9 checkout. Python 3.14: 42 tests passed and synthetic demo passed, including the new actual local MCP/loopback test with mock provider. No real token, provider call or DNS change.

## 2026-12-24 10:23 — Cloudflare acceptance preparation
- 42 tests pass on Linux; real stdio MCP and loopback HTTP with a mocked Cloudflare upstream. Read/incorrect-zone denial, service stop with independent demo still available, full session revoke and audit verified.
- Handle documented optional paused field without inferring a boolean; add schema fixtures. No nameserver changes, real provider credentials or live provider requests.
- Internal source review of Cloudflare connector, local API, SDK, Keychain and execution boundaries performed; not independent certification. See [live acceptance checklist](LIVE-ACCEPTANCE.md). Mac must sync and rerun.

## 2026-12-24 09:41 — Repo-native handoff
- Added AGENTS.md, STATE.md, this worklog and the initial architecture decision. No runtime code changed.
- Next: independent review and disposable live-provider acceptance.

## 2026-12-24 09:19 — macOS acceptance
- Source: [b31b149](https://github.com/crabfish-dev/mcp-vault/commit/b31b149f5fa1813fcf753b402bccf1c19249887c). Fresh local checkout, optional macOS dependencies installed, all 40 tests passed; synthetic demo passed.
- Actual Keychain: synthetic approval/execution/replay, independent process restart, missing-item refusal, no fallback, temporary state cleaned. ACL-denial and running-process lock behavior not established.
- Retired old v0.3 demo server and tunnel; no v0.9 cloud transport or provider call claimed.

## 2026-12-24 00:03 — v0.9 published
- [b31b149](https://github.com/crabfish-dev/mcp-vault/commit/b31b149f5fa1813fcf753b402bccf1c19249887c): explicit Keychain provider, local executor, synthetic-only file mode, first-run UX. 40 tests in author environment.
- Earlier releases: role-scoped GitHub, Cloudflare, Meta and Instagram; local-only ad-plan drafting and credential retirement. See README and Git history for release-specific evidence. All provider tests used mocks.
