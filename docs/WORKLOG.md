# Development worklog (UTC)

Append at meaningful checkpoints. Source commits are linked where known; old entries are retained. This is a technical history, not a place for secrets, raw logs or private context.

## 2026-12-24 15:01 — native Keychain acceptance
- Separate reviewer verified 52/52 tests on published bc5af350, explicit disposable native Keychain lock/restart/STOP, all credential imports denied, and no changes to default/search-list. Linux 52/52. No provider credentials or network calls. Production-capable backend and separate identity/ACL remain open.
- Earlier remediation 741685b: 50/50 on Mac/Linux; independent focused retests pass; emergency stop remains available under rate/audit exhaustion. See review results.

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

## 2026-12-24 — bounded review remediation
- Fresh cloud checkout of review checkpoint 768c5a3; earlier dirty checkout was not modified. Added provider import guard, persistent terminal or owner HTTP stop, per-claim key recheck, ancestry/sidecar validation, authenticated preparse request limits, fixed-size upstream buffering and dependency floors.
- Linux original environment: 47 tests passed, standalone synthetic demo passed. Fixed direct dependency environment: see follow-up test evidence. No live provider/account operation or Mac ACL test. New tests use generated synthetic fixtures only.
- Isolated Linux Python 3.12 environment: MCP 1.30.0, FastAPI 0.168.4, pip check clean; all 47 tests passed in 14.803 s and standalone synthetic demo passed. pip-audit scanned 66 dependency entries (one skip: unpublished mcp-vault project), reported zero known vulnerabilities. Version-only runtime constraints captured for Linux; not hashes or a Mac graph, not a security guarantee.
- Retest needed: separate reviewer on exact revision; actual Mac Keychain denial/ACL and stop/restart; stale-state prevention/issuer revoke; remaining bounded total upstream/owner overview and unauthenticated request throttling limitations. NO-GO remains until sign-off.
- Separate retest identified three additional issues: invalid bearer hit Keychain before authentication, audit capacity rolled back revocations/retirement, and shared request budget blocked owner STOP. Follow-up moves bearer validation before key lookup, rate limits ordinary ingress before auth, preserves safety changes at audit cap (persistent gap, audit verification false, explicit receipt), and reserves a distinct owner-authenticated STOP/revoke budget. Full pinned Linux suite: 50/50 in 19.673 s, including invalid bearer flood, capped audit and agent flood tests. Synthetic demo passed in suite. NO-GO remains pending independent retest and Mac validation.
- Explicit-target disposable Keychain instrument: legacy native Security framework opens only fixed pre-existing file inside fresh private state, checks returned path and unlocked state, disables interaction during serialized calls, uses explicit reference for find/add. No fallback, default/search-list mutation, unlock or deletion. Opt-in synthetic-only, denies provider imports and provider-capable executor injection. Linux 52/52 tests passed (14.320s) with mocked native adapter plus synthetic demo; native API/ACL/lock proof still pending Mac review. See DISPOSABLE-KEYCHAIN.md. No real credentials.
