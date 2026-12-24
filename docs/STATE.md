# Current development checkpoint

Updated: 2026-12-24 15:01 UTC  
Verified code: [native disposable Keychain revision](https://github.com/crabfish-dev/mcp-vault/commit/bc5af350cabecfceb1c55ef81b5cf2ce883ec16a)
Development branch: main. The current acceptance patch follows the verified v0.9 baseline; inspect Git HEAD for its exact commit.

## Goal
One provider-neutral MCP service that lets an authorized agent act under scoped, expiring roles without handing the agent raw credentials. Local edition first; independently reviewed real-provider proof before hosted confidential execution.

## Verified
- v0.9 contains explicit macOS Keychain storage, synthetic-only dev-file mode, local execution interface, separately scoped GitHub, Cloudflare, Meta Page, Meta Ads account/campaign and Instagram tools.
- Published code was installed in a fresh macOS test checkout; all 40 unit/integration tests passed (Python 3.14, 2026-12-24). Synthetic HTTP demo passed.
- On actual macOS Keychain, a temporary synthetic vault stored its key, executed an approval-gated fixture, denied replay, retained an authentic audit across a separate-process restart, and refused startup after its own disposable key was deleted; no master.key fallback or cleartext fixture in the database. The temporary item/state were cleaned up. Keychain ACL denial/lock behavior and running-process key lifetime are **not** fully tested.
- Legacy v0.3 demo processes retired; no claim that the v0.9 ChatGPT tunnel is connected.

- Follow-up acceptance: 42 tests passed on the Linux development host. Actual stdio MCP client and loopback HTTP broker used a mocked Cloudflare upstream. One allowed pending-zone read succeeded, wrong-zone and post-stop reads failed, synthetic role still worked, and full session revocation stopped all subsequent calls. No real upstream token or provider call. The same patch was synced to the Mac; 42 tests and synthetic demo also passed there.
- Optional Cloudflare `paused` omission now returns `null` (unknown); explicit malformed values fail closed. No default to false.

- Owner-selected active-zone comparison via existing authenticated CLI returned active/not paused. No DNS modification, no token enrollment and no Vault-mediated live provider call. Independent review brief prepared: [review packet](INDEPENDENT-REVIEW-PACKET.md).

- Separate security review and remediation completed for targeted code findings; Linux 50/50 (author) and Mac 50/50 (separate reviewer), focused retest 8/8. Actual synthetic Keychain restart, stop, item deletion and running/startup denial verified. ACL and isolated lock test blocked by current keyring library ignoring explicit Keychain target. See [review results](INDEPENDENT-REVIEW-RESULTS.md). No live credential enrolled.

- Native explicitly targeted **synthetic-only** Keychain mode passed 52/52 on Mac and Linux. Actual lock, unlock, restart denial and durable STOP validated on private disposable Keychain, default/search list unchanged. Provider imports/execution denied and temporary file removed. Distinct OS/process ACL isolation and production-capable backend remain unverified.

## Next acceptance milestones
1. Build and separately review a production-capable explicitly targeted credential store with dedicated trusted process/OS identity and ACL isolation. Synthetic-only lock acceptance passed; no production readiness or professional audit.
2. Cloudflare: pending-zone and omitted-paused response fixtures now pass; after remaining gate clears, enroll short-lived Zone Read for exactly one disposable zone. Compare actual status with dashboard; stop the role and verify the next read is denied and the other role still works. Revoke test token separately. Pending zones do not require nameserver changes.
3. GitHub: temporary app/key procedure and disposable initialized repo; create one harmless new branch/commit, confirm head, reject replay, revoke credentials. No default-branch change. App signing keys require explicit deletion; installation tokens expire separately.
4. Meta/Instagram: scoped test assets, Page and professional-account follower reads, historical Ads metrics matched to Ads Manager; distinguish no report rows from zeros or failure. No ad spend or live publishing.
5. X: design and implement read-only fixed-scope connector; verify current API access and charges before calling. Not implemented in v0.9.
6. Prove actual v0.9 ChatGPT transport separately from local MCP; owner console on phone and native mobile invocation are separate tests.

## Open boundaries
No real provider request has been verified through v0.9. No production secrets enrolled, independent audit, mobile device proof, cloud TEE, or always-online hosted executor. Local storage is not TEE and running processes may retain decrypted material. Owner Disconnect clears browser state; only confirmed service/session revocation stops future authorized calls. No claim of cancelling in-flight action.

## Resume commands
```sh
git status --short --branch
git log -1 --oneline
python -m unittest discover -s tests -v
python -m vault.demo
```
Use a fresh synthetic state directory for tests and the setup documented in README; avoid existing vault databases and listeners.

## Remediation checkpoint — 2026-12-24 UTC
Separate review completed: NO-GO, see INDEPENDENT-REVIEW-RESULTS.md. Author remediation on main adds import rejection in default dev-file mode, explicit persistent owner STOP (new claims denied even after restart), per-claim key-provider availability comparison, ancestor and SQLite sidecar checks, authenticated REST/MCP/relay pre-parse checks and bounded bodies, rate/concurrency/audit/mailbox ceilings, and fixed direct dependency floors. Synthetic tests only. No provider enrollment, Mac ACL proof, external audit anchor, or in-flight cancellation. Fresh state only; never restore a pre-revocation database. Independent retest and exact installed dependency advisory scan still gate real credentials.
Isolated Linux dependency validation: 47 tests passed (14.803 s), standalone synthetic demo passed, pip check clean; MCP 1.30.0 and FastAPI 0.168.4. pip-audit reported zero known vulnerabilities among 65 scanned dependency entries; unpublished project itself skipped. Linux runtime version constraints recorded. Retest actual Mac dependency graph separately.
Follow-up review fixes: 50/50 pinned Linux tests, including three adversarial regression cases. Owner emergency controls reserve separate authenticated capacity; capped audit records a persistent safety gap and commits revocation/retirement/STOP. Invalid bearer never invokes Keychain. Independent retest required.
Explicit-target Keychain test instrument added (synthetic-only); Linux 52/52 (14.320s), fake backend tests. Default production path unchanged; native ABI/target proof, lock/ACL and dedicated process identity still need independent Mac review. Follow docs/DISPOSABLE-KEYCHAIN.md; NO-GO for real credentials.
