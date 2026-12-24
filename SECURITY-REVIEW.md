# Pre-real-credential gate: author review, not an independent audit

## Already tested with synthetic data
- Private key import is a terminal-only path, separate SQLite AES-GCM key table,
  denied browser staging route and no secret value in owner overview.
- Session purpose fixed at creation, legacy/default demo sessions cannot request
  publication. Publication session is 15 minutes and owns one exact staged grant.
- Exact owner-reviewed file content, pinned repo, base SHA and unique create-only
  branch; no write to existing branch. Likely credential patterns rejected but
  heuristic scanner cannot prove source is free of secrets.
- Mock token issuance verifies repository list, exact permissions and TTL,
  fixed API origin, no redirects, best-effort revocation. Durable consume of
  request and publication job blocks retries. A ref mutation with ambiguous
  response requires manual reconciliation. PR creation remains optional; PR
  result may be unconfirmed even when branch was created.
- Legacy job schema intentionally fails validation; use fresh vault.

## Stop conditions before accepting a real key
1. Independent reviewer inspects encryption/key storage, local process/file
   permission assumptions, local owner auth/session revocation, bridge isolation,
   dependencies/SBOM, request validation, TLS, filesystem symlink/hardlink races
   and operating-system keychain/secure storage plan. Current master key resides
   on same host; a malicious same-user process is outside this prototype boundary.
2. Review all remote MCP/relay endpoints with untrusted inputs, nonce and
   replay/expiry handling, malformed and oversized payloads, rate limit/DoS,
   error sanitization and no credential fields in model-visible tools. No
   independent security test of the OpenAI tunnel is claimed by this package.
3. Review owner UI exposure; owner bearer is a powerful local capability,
   not MFA or biometric authentication. No screen recording, shared console,
   public owner listener, or owner token in environment variables, command
   arguments, logs, prompts, screenshots. Use OS-separated trusted user/process.
4. Review GitHub's actual installation token response schema and repo selection
   under the intended GitHub App. Fail closed if restrictions cannot be confirmed.
   Confirm no administration/workflows/secrets permissions, no bypass rules,
   no broadly installed organization app. Protect default branch and require
   owner review; this connector does not inspect all GitHub branch rules.
5. Verify no private key, installation token, bearer token or private job
   contents in logs, relay, database plaintext, crash reports, Git history or
   package archive; commit only reviewed source. Sensitive metadata remains
   plaintext in SQLite. Audit HMAC is not external append-only evidence;
   suffix deletion, snapshot rollback and same-user compromise are not prevented.
6. Run mock suite; simulate crash before and after actual external side effect,
   network timeout, lost response, token revocation failure and concurrent
   requests. Provider mutation must not automatically retry. Verify manual
   reconciliation can detect an existing branch/PR at exact expected parent.
7. Only after review, test a **disposable private repo**, not production:
   initialize default branch with one harmless README via owner GitHub UI
   (Git Data API cannot create a ref in empty repo); install a separate test
   GitHub App only for this disposable repo. Use Contents read/write and
   Pull requests read/write only if needed, Metadata read. Generate short-lived
   test key in trusted device UI and save privately; import from local terminal.
   Verify App/installation IDs, selected repository and default branch head
   independently. Stage one exact nonsecret file under distinct mcp-vault/*
   branch. Approve once, verify branch head and optional PR from GitHub UI,
   inspect audit and expiry/revocation. Try replay and disallowed scope; no
   second write. Remove installation, revoke test signing key/session and delete
   disposable repo only with owner's permission.
8. For the actual empty crabfish-dev/mcp-vault repository, owner should first
   decide whether initial commit is acceptable and manually bootstrap the base
   branch. Verify the published base SHA and app selection after that; do not
   reuse the disposable key. No actual account changes or key generation are
   included here. Treat this as a staged prototype, not ready for production
   secrets until gate passes.

## Open gaps
Key rotation, unlock/lock lifecycle and secret zeroization, external audit root,
host compromise, offline backups and recovery, owner phishing/authentication,
per-pair quotas and verified cross-network TLS are not solved. A real GitHub
token response, actual installation revocation, and ChatGPT integration with
publication permissions have not been tested. Do not claim the synthetic demo
or the mock suite proves production security.

## v0.5 developer-role additions
Review path policy and all generated code before turning on automatic role.
Automatic approval is scoped owner opt-in; max proposal count is a lifetime
budget (not sliding-window requests/second); denial-of-service protection and
strong sandboxed code provenance are still open. Owner review displays full
replacement text, not a computed diff. The owner should inspect against pinned
base; auto mode deliberately skips this manual step. Verify that policy is
immutable, exact path allowlist and payload caps hold, secret scanners do not
create a false sense of security, base changes fail closed, branch names are
broker-generated and protected branches untouched, no agent can mint sessions,
and the stop/revoke path works across the actual chosen transport. The
published artifact is a prototype, not an independent security certification.

## v0.6 multi-service role review
Verify independent service authorization, expiry, budget, and stopping in the
actual chosen transport, including a revoked global session. The Cloudflare
bearer is not a dynamic installation token, so its provider-side scope and
expiry must be checked by owner separately; broker revocation does not
revoke it at Cloudflare. Inspect no raw token or response reaches model, UI,
audit, logs, exception trace, or plaintext SQLite. Mock tests only, not
independent review. Local process compromise, broad token accidentally imported,
shared owner identity, and platform-level approvals remain separate concerns.

## v0.7 Meta and asynchronous receipt review
Before real token import, verify Meta's exact Page access mode, supported
version, minimum scopes, provider expiry/rotation and app secret proof.
Test Page ID mismatch, absent/malformed counts, denial, network timeout and
credential-bearing error payload. No provider response string or secret should
reach model, audit or log. Test role independence with all three active.
Distinguish queued, pending/processing, authenticated response and expired
unconfirmed; no claim mailboxes execute while device is unavailable. Verify
lost reply reconciliation and no blind retries of side effects. Independently
inspect actual mobile owner UI, HTTPS access, OS service account/key storage
and always-online host deployment before relying on them. These are open
security gates, not an independent audit.

## v0.8 review additions
Verify owner retirement atomically invalidates the exact provider-ref grants,
tombstone cannot be reused and replacement needs fresh authorization. Actual
SQLite physical erasure and upstream token revocation are not guaranteed;
review backups and same-user/host compromise. Verify ad account/campaign ID,
single aggregate and precise currency/date range against provider dashboard;
no report value is an authorization to spend. Validate Instagram app/asset
authorization independently. Local draft plan is not a real paused campaign.
Do not add provider mutations without exact budget/currency/asset authorization,
approval/verification/stop and uncertain-write handling. Container template
must be built and reviewed with private networking and secrets-handling tests;
no independent audit or live deployment was performed.

## v0.9 key and executor gate
On actual macOS inspect Keychain backend/ACL, restart same vault, deny key
access and verify process refuses startup, remove disposable key and verify
no new key or fallback, confirm wrong directory/key/provider refuses. Inspect
argv/logs and database for key absence. Test single trusted OS identity,
same-Python-process risk and unlock behavior; no TEE or hardware guarantee.
Local execution interface isolates method selection, not an adversarial
same-user process. Cloud backend is design-ready interface only. Review
filesystem ancestor/symlink permissions, backup/key recovery, concurrency and
provider-claim races independently; ongoing socket, host firewall, owner
token exposure and audit truncation risks remain. Dev-file CLI is synthetic
only and disables provider calls. Browser owner read grants require explicit
confirmation; verify scoped agent cannot grant role. No visual mobile or
live Mac testing done by author.

### Review remediation and remaining gates
Default dev-file now rejects connector imports before reading the terminal file; explicit executor injection is for trusted synthetic tests only. Existing dev-file vaults must not be upgraded into production or reused. Owner can use `mcp-vault-admin --directory PRIVATE_STATE stop` (type STOP), or authenticated POST /owner/stop. Stop irreversibly denies new claims in that state, including after process restart. Stop does not erase keys, cancel in-flight operations, or revoke a provider credential; also stop the isolated process and separately revoke issuer credentials. New sessions check key-provider availability, and each new claim re-reads the key to detect a denied/missing/changed key. This is not proof of actual macOS Keychain lock or ACL behavior. Never use a stale backup; freshness/anti-rollback still requires external design. Validate fresh private 0700 state and actual OS ACLs on a trusted isolated account, not a shared writable tree. Filesystem checks are defense in depth, not a sandbox against same-UID or privileged attackers; trusted system aliases/sticky temporary ancestors are supported.
HTTP ingress has authenticated pre-parse checks, maximum 1 MB body (relay ~101 KB), 15-second receive deadline, process rate cap and bounded CLI connections. Provider results reject compression, buffer at most 1 MB and check elapsed time while reading; per-I/O timeouts remain, not a guaranteed hard global execution deadline. Audit capacity fails closed at 100,000 entries; relay mailbox max 10,000 entries; no automatic deletion or robust multi-process DoS protection. Use private loopback with OS limits. Owner overview may still grow; no internet exposure, no production enrollment. Reproducible Linux Python 3.12 versions are in requirements-linux-py312.lock (version-only, not hash locked); Mac graph must be resolved/scanned separately. Independent reviewer retest and current dependency advisories are mandatory before credentials.
Safety-control follow-up: authenticated STOP/revoke has separate process budget; terminal safety controls remain preferable during load. A full audit cannot block owner revocation, retirement or STOP: the operation commits with audit_recorded:false and a persistent audit_safety_gap flag; verify_audit returns false thereafter. This is an explicit audit integrity failure requiring investigation, not a claimed complete audit. Invalid bearer is rejected before Keychain access; ordinary HTTP ingress is rate-limited before auth. This does not guarantee availability under connection saturation, disk failure, malicious same-UID processes or distributed load.
