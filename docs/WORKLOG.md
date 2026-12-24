# Development worklog (UTC)

Append at meaningful checkpoints. Source commits are linked where known; old entries are retained. This is a technical history, not a place for secrets, raw logs or private context.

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
