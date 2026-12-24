# Working on MCP Vault

## Resume before changing code
1. Read [docs/STATE.md](docs/STATE.md), then the latest relevant entries in [docs/WORKLOG.md](docs/WORKLOG.md) and [docs/adr/](docs/adr/).
2. Check the actual branch, HEAD, working tree and upstream. Reconcile discrepancies with the checkpoint; never reset or overwrite someone else's changes to make the checkpoint match.
3. Confirm the current requested outcome and scope. A recorded plan is context, not permission to expand access, spend money, or expose a service.
4. Read the relevant source and tests; use `python -m unittest discover -s tests -v` and `python -m vault.demo` as the synthetic baseline.

## Checkpoint at meaningful milestones and before switching repos
- Update STATE with the last **verified** source revision, outcome, test environment, known limitations, next task, and blockers. Distinguish code written, installed, tested, published and live.
- Append a dated UTC entry to WORKLOG for meaningful progress, decisions or failed experiments. Reference source commits or issues and test results; avoid duplicating Git diffs. Use `git log` for commit history.
- Record significant architecture decisions in numbered ADRs; preserve superseded decisions and link replacements.
- Put runtime logs, detailed traces and private task context outside Git. Never commit credentials, tokens, owner/session identifiers, account or installation identifiers, private conversation content, user machine paths, or raw provider responses. Public docs must be safe for anyone to read.
- Keep checkpoint updates alongside their relevant work where practical. A docs-only checkpoint may refer to the preceding verified source commit; do not invent a self-referential commit hash. If interrupted, explicitly mark unverified work.

## Security boundaries
Local-first. Keep provider credentials out of agent-visible messages and tool responses. Use explicit per-service, asset-bound, time-limited roles; keep stop/revoke and audit separate from the provider's own revocation. No arbitrary URL/command execution. Do not enable production credentials before the independent review gates in SECURITY-REVIEW.md. No live spend, publishing or other provider mutations outside the user's approved scope. Cloud TEE is a future design, not an implemented feature.
