# MCP Vault · 0.9.0

An experimental, local-first credential **use** broker, not a password manager.
A model sees opaque references and authorized results, not the stored plaintext.
The synthetic demo remains available; GitHub, Cloudflare and Meta integrations are mock-tested prototypes. **No production credentials until reviewed.**
Desktop and phone browsers share a responsive owner approval interface.

## Run

Python 3.11+; install from the local source checkout, not an assumed published PyPI package:

```sh
python -m venv .venv
source .venv/bin/activate
pip install -e .
python -m vault.demo
# Synthetic UI only (explicitly use a fresh demo directory)
mcp-vault --key-provider dev-file --directory ./demo-state init
mcp-vault --key-provider dev-file --directory ./demo-state serve
```

Open http://127.0.0.1:8765 on the same machine. Enter the one-time owner token privately.
Create a synthetic secret with ref `demo-secret`, register an agent, create a session
with a conversation label, and grant that session `demo.verify` for the reference.
Copy the resulting short-lived session token privately. Keep owner tokens separate.

For a local MCP client that supports stdio, configure the server command
`mcp-vault-mcp` in the same environment, with `VAULT_URL=http://127.0.0.1:8765`
and `VAULT_SESSION_TOKEN` injected securely by the client runtime. Do not put real
credentials in the config, chat, screen recording or repo. The token is a scoped
broker capability, not a downstream secret. Request `request_use` for
`demo-secret`; refresh the web approval inbox and approve the exact request;
then invoke `execute_use` on the returned ID. A second execution is rejected.
Deny or revoke a session to invalidate future uses.

SDK usage:

```py
from vault.sdk import Client
# session_token comes from owner-mediated provisioning, never an LLM prompt.
client = Client("http://127.0.0.1:8765", session_token)
request = client.request("demo-secret")
# owner approves request in web UI
result = client.execute(request["request_id"])
```

## Security design

Separate owner and runtime bearer capabilities; agent/session labels are metadata,
not authentication from ChatGPT. Owner creates each session and explicitly grants
an operation for a single reference. Session expiry is bounded to 24 hours;
each request needs one-time approval within five minutes. SQLite transactions
serialize consume/deny/revoke; a request ID cannot be reused. AES-256-GCM with random
96-bit nonces and reference-bound authenticated data encrypts payloads; directory
and key permissions are checked. A local master-key file is separate from SQLite
but located on the same machine. Audit HMAC chain detects modified log entries,
not deletion of a suffix or an attacker with the master key; export/checkpoint
signed roots externally in a production design. Audit metadata and secret labels
are not encrypted; use opaque labels, never secret values. No arbitrary URL,
header, argument, script, or secret-read MCP tool. Schema rejects unknown fields
and validation errors never echo bodies. HTTP access logs disabled.

### Trust boundary and limitations

This proof of concept isn't safe against malicious local processes with access
to the vault directory or broker process. No OS keychain, recovery/rotation,
biometric auth, hardware-backed device pairing, production OAuth, real connector,
native mobile package, external security review, or ChatGPT-specific MCP
integration yet. Owner session token is privileged; no shared bearer across
untrusted clients. Agent credentials are provisioned manually and session
tokens are bearer capabilities: a stolen one can issue scoped requests until
expiry or revocation, but approval is required for each use. No claim of
zero-knowledge remote hosting. Audit covers validated broker operations, not
all tools or unauthenticated network attempts; logs have metadata only.
Use synthetic data and trustworthy local environment only.

## LAN, remote and mobile roadmap

Loopback by default. For a private test with separately issued trusted TLS certs,
set `VAULT_ALLOWED_HOSTS` to the intended LAN hostname or IPv4 address and run
`mcp-vault serve --host <LAN-address> --tls-cert <cert> --tls-key <key>`.
Phone browser uses that hostname and port, not its own localhost. Restrict firewall
to paired devices. Never forward the port publicly; the prototype does not implement
device pairing (owner token is the test authentication mechanism). HTTPS and
user-managed TLS trust must work before sending token; don't bypass cert checks.
Mobile UI is responsive web, not iOS/Android integration.

Remote design: local daemon maintains an authenticated outbound connection to an
untrusted relay; remote MCP server authenticates client with scoped, audience-bound
tokens. Pair devices with a user-verified key fingerprint, protect operations with
end-to-end encrypted/authenticated envelopes, require nonce/expiry/replay validation,
and bind owner approval to the exact operation, destination, client identity, and
request ID. Relay stores ciphertext only; decrypt/execute locally, return filtered
results. Policy must be enforced on local executor even if relay compromised.
Avoid arbitrary proxies and credential passthrough. Build and review real connectors
individually, validation for redirect/SSRF/output leakage; prefer scoped OAuth.
A remote agent needs a supported integration and the local device awake; neither
relay nor unattended mobile background execution is implemented.

## Tests
```sh
python -m unittest discover -s tests -v
```
Includes real MCP stdio client against HTTP listener and synthetic vault, plus
deny-by-default, cross-session, replay, expiry, revoke, malformed inputs, ciphertext
tamper, audit tamper and plaintext leakage checks.

## v0.2: owner-staged GitHub App publication

**Experimental, mock-tested only.** The owner creates and installs their own GitHub
App on selected repositories (Contents read/write; Pull requests read/write only
if PR creation wanted; Metadata read). Never configure bypass permissions.
Owner initializes an empty repository outside the broker (for example create
an initial README from GitHub's authenticated UI); this connector requires an
existing base branch and known commit SHA. No actual remote setup was performed.

**v0.4 replaces browser staging and the old job schema.** Migrate via a
fresh vault directory; revoke any older demo/publication sessions; do not import
a v0.2/v0.3 key-bearing job. The owner imports a separate GitHub key via local
terminal using private 0600 PEM file (outside repo, chat, and stream):

```sh
mcp-vault-admin import-key app-key /private/path/app.pem
```

The command prompts for owner token with echo disabled; it validates an RSA key,
encrypts it in the vault, and does not print it. The original downloaded file
still exists; protect or remove it under your local retention procedure.
Create a 0600 job JSON file separately, **no private key or credentials**:

```json
{
 "app_id": 123,
 "installation_id": 456,
 "key_ref": "app-key",
 "owner": "your-org",
 "repo": "your-repo",
 "base_branch": "main",
 "base_sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
 "branch": "mcp-vault/feature-1",
 "files": {"README.md": "Example content"},
 "message": "Document feature",
 "create_pr": true
}
```

In a private terminal, `mcp-vault-admin stage-job job-ref /private/path/job.json`
displays exact escaped file contents and digest metadata. Type STAGE after
human review. Register a distinct agent through private owner UI, then use
`mcp-vault-admin publication-session agent-id task-context job-ref session.json`
to produce a 15-minute publication-only session and scoped grant; configure a
separate approved client privately. Ordinary UI/legacy sessions are permanently
demo-only. Do not reuse the demo tunnel/session.

Job and signing key are separately encrypted under distinct references. Approval displays repo,
base, exact SHA, branch, commit message, PR intent and SHA256 of each file.
Inspect exact file content before staging; hashes are not a substitute for a
human diff review. Never stage raw credentials in a publication file or message.
Grant the reference only to the intended session and operation
`github.publish`. Use the same two-phase request and execute pattern.
The model cannot supply a replacement repository, branch, SHA, URL or contents
at execution. App JWT signed locally with RS256; installation token requested
for the named repository and minimum permissions, never returned to the agent.
API host fixed, redirects disabled; returned repository, exact permissions and expiration validated before use. Token revoked best effort after use; result reports whether revocation was confirmed. A failed or ambiguous ref write is reported as uncertain, not as success.
Only a new mcp-vault/* branch can be created; existing branches are never
updated, default branch never written, no force writes. GitHub rejects policy
restrictions; this implementation does not inspect all branch rules. Base checked
twice (not atomic with create-ref; exact approved parent remains pinned).
If PR fails after branch creation, result reports PR unconfirmed, not rollback.
If network/process fails during a mutation, inspect GitHub manually; do not retry
blindly. A request is durably consumed before any remote operation; revocation
after consumption cannot cancel in-flight calls. Staged publication jobs are immutable and once consumed cannot be requested again, even with a fresh request ID. Reconcile provider state first; stage a new job only after a separate review.

## v0.2: authenticated remote MCP

In addition to the owner UI server, run a separate process against the same
private vault directory:

```sh
mcp-vault remote --port 8766
```

Endpoint http://127.0.0.1:8766/mcp speaks stateless MCP Streamable HTTP with a
pre-issued per-session Authorization: Bearer capability. It authenticates every
HTTP request, revalidates session at request/execute, protects against host
rebinding and exposes only request_use/execute_use. Owner API not exposed here.
For private LAN use, provide trusted TLS cert/key, explicit --allowed-host
(e.g. vault.local:8766), and bind a private interface; restrict access by firewall
or authenticated VPN. Don't expose a public listener. No OAuth authorization
server or discovery, no zero-trust relay, no dynamic pairing yet. Existing MCP
clients that accept custom bearer headers can test this transport; ChatGPT's
custom remote MCP connection is **not** verified and may require supported
OAuth flow and an accessible HTTPS endpoint. Do not copy the token into chat.
No real installation token or GitHub network mutation was used in tests.

Sources:
- https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/authenticating-as-a-github-app-installation
- https://docs.github.com/en/rest/git/trees
- https://docs.github.com/en/rest/git/refs

## v0.3: outbound encrypted relay (experimental)

This is independent of FishEye, ChatGPT, and the cloud desktop environment.
A device can keep its vault local, poll a separately deployed mailbox over
HTTPS, execute only locally approved operations, and post sealed responses.
The remote agent's MCP adapter uses the separate encrypted mailbox client.
Neither side opens an inbound port on the vault device.

Generate one pair per isolated agent session, on a trusted offline computer:

```sh
mcp-vault-relay pair --prefix demo-pair
```

Three private 0600 files are emitted. Transfer each individually through
an authenticated private channel, never chat, source control, or livestream:
- demo-pair-relay.json: routing pair ID and role tokens ONLY, no encryption keys.
- demo-pair-device.json: device token and two directional AEAD keys.
- demo-pair-client.json: client token and the same directional AEAD keys.

On relay host (private directory owned by service identity):

```sh
umask 077
mcp-vault-relay provision --db relay.sqlite --config demo-pair-relay.json
mcp-vault-relay serve --db relay.sqlite --host 127.0.0.1 --port 8770
```

A regular deployment should run on a private VPN-accessible server with managed
TLS certificates and firewall, or behind a deliberately configured HTTPS reverse
proxy. Do not expose the default test listener publicly. HTTPS certificate
verification is required; do not turn it off. To bind a non-loopback address
directly the CLI requires --tls-cert and --tls-key. No TLS certificate
provisioning or internet deployment is included.

On the device, run the owner UI as before; create the session, grant only the
needed operation and reference, and privately save the scoped session token in
a 0600 JSON file with key session_token. Then:

```sh
mcp-vault-relay device --url https://YOUR-PRIVATE-RELAY --config demo-pair-device.json --vault ~/.mcp-vault --session-config session.json
```

On the remote agent's machine configure a stdio MCP server:
`mcp-vault-relay mcp --url https://YOUR-PRIVATE-RELAY --config demo-pair-client.json`.
For a same-machine synthetic test only, both commands can use
http://127.0.0.1:8770. MCP tools are request_use, request_status, execute_use.
The owner approves on their device through the existing local UI.
To disable a pair, revoke the device-side vault session as well as
`mcp-vault-relay revoke --db relay.sqlite --pair PAIR_ID` on relay host.
Revoke the vault session immediately if the relay is untrusted.

Envelope protocol uses AES-256-GCM with distinct random 256-bit keys for each
pair and direction. Fresh 96-bit nonces and authenticated pair ID, message ID,
direction, protocol version and expiry bind each envelope; payload allows only
request, status and execute. Relay hashes role tokens, stores sealed ciphertext
and routing metadata, and cannot decrypt or execute. Vault session credential
never leaves device. Device durably claims message ID before dispatch; duplicate
deliveries return stored encrypted response, not a second execution. If the
worker crashes after claiming and before storing a response, the operation is
intentionally unresolved; reconcile local request status and provider state,
never blindly retry. Relay restart preserves mailbox; response expiry bounds
delivery. Local broker consumes actual action before outbound provider mutation.

**Not production ready**: manual pairing requires secure transfer of shared
keys; no biometric approval, signed device identity, hardware-backed encryption,
forward secrecy, OAuth/discovery, automatic key rotation, tenant quotas,
malicious-relay availability guarantees, retention cleanup, or external audit.
Relay sees timing, pair IDs, expiry and ciphertext sizes; bearer tokens visible
to the relay allow routing impersonation but not new valid encrypted messages.
A stolen client or device config compromises that pair's traffic; vault session
policy still applies. Relay can suppress messages, delay responses and retain
ciphertext. SQLite holds durable receipts and needs access control/backups and a
production retention plan; never delete replay receipts while a valid envelope
could still be delivered. Revoking relay routing cannot undo an already
executing action. Only one worker per pair supported operationally. Mobile native
background polling, deployment across the public internet and ChatGPT custom
connector integration are not demonstrated. Current tests use localhost HTTP
with no real secrets. A live HTTPS host requires a separate security review.

Run `python -m unittest discover -s tests -v` (18 tests, including local real
HTTP server restart, duplicate delivery, tamper/expiry and revocation checks).

## v0.5: developer role, manual review or automatic publication

One-time owner policy setup permits remote coding agents to submit actual
file contents without the owner manually transferring every revision. The
default is manual: each proposal requires ordinary approval. An owner may
explicitly opt into automatic approval for the specific short-lived session.
This is a broker policy, **not** blanket authorization in ChatGPT or other
client tools; those platforms may retain their own confirmation gates.

Create a private 0600 policy JSON, after importing the signing key locally,
registering a dedicated agent, and verifying the exact initialized default
branch SHA:

```json
{
 "app_id": 123,
 "installation_id": 456,
 "key_ref": "app-key",
 "owner": "your-org",
 "repo": "your-repo",
 "base_branch": "main",
 "base_sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
 "branch_prefix": "mcp-vault/billie-",
 "paths": ["README.md", "src/app.py"],
 "auto": false,
 "create_pr": true,
 "max_changes": 2
}
```

Run `mcp-vault-admin developer-session agent-id context policy.json session.json`
privately. Explicitly type ENABLE MANUAL or ENABLE AUTO depending on selected
policy. The output session is 15 minutes long, immutable and bound to exact
repo/base SHA/paths, mode, branch prefix and max 1–10 proposals total.
Each proposal expires in five minutes. No initial grant to arbitrary secrets.
An agent cannot change its role, expand paths, choose target repo or branch,
or grant itself other operations. Session revocation stops future actions,
not an already-consumed in-progress network write.

Connect the authorized MCP client with this session (existing direct transport
or v0.3 relay device). Call:

1. `propose_change(base_sha, files, message)`: full UTF-8 file replacements,
   not shell commands, URL fetches or arbitrary patches. Exact filenames must
   be pre-allowed, and sensitive extensions and credential-like content
   are rejected. Contents encrypted and pinned to immutable job.
2. Manual role: owner views exact file contents in approval inbox, reviews
   against base externally, approves. Auto role: bounded policy marks proposal
   approved immediately; no additional per-proposal approval required.
3. `execute_use(request_id)`: create one new random branch with the approved
   prefix (never update existing branches or default), commit files and
   optionally create PR to the fixed base. GitHub token scope and TTL checked.
   Execution consumes the proposal even on error. Inspect GitHub manually on
   ambiguous result; do not retry blindly.

This initial version allows only new feature branches from a single pinned
base commit per role, not incremental updates to the same branch or automatic
merge. It cannot bootstrap an empty GitHub repo: owner must initialize it
once (e.g. README using GitHub UI), confirm base SHA and selected app
installation, then complete independent review and disposable-repo test
in SECURITY-REVIEW.md. Later role provisioning can pin a new base.
No real credentials in the demo; an automated role is intentionally limited
to explicit file allowlist, small payloads (50 files max, 100KB/file, 500KB
total), up to 10 proposals, and 15-minute lifetime. Secret scanner is heuristic
and cannot guarantee generated files contain no sensitive information.
Auto mode should initially be used solely for nonsecret disposable source
with a private test app, not important repositories or production credentials.

24 synthetic tests cover manual/auto proposals, real MCP tool invocation to
mock GitHub API, scope, immutable role, expiry/revocation, replay and previous
connector/relay cases. No actual account or GitHub write tested.

## v0.6: two independently scoped service roles, one MCP connection

GitHub development and Cloudflare zone status can share one session token,
without sharing the downstream credentials. The model sees one MCP server
with discoverable tools; authorization is checked per operation, not implied
by tool discovery. The general session must remain active, but each role may
expire or be stopped independently.

Cloudflare is read-only, fixed to one owner-selected 32-character zone ID.
The only network operation is GET https://api.cloudflare.com/client/v4/zones/{zone_id},
no caller-defined URL, method or request body. Responses expose only the pinned
zone ID, enumerated lifecycle status and paused boolean, not account details,
DNS records, nameservers, raw provider messages or API tokens. Provider
redirects or malformed responses fail closed. Network failures report offline;
each attempted read consumes budget, no blind retry. Token scope is not
verified independently by this prototype: owner must create **Zone Read,
specific zone only**, with short provider-side expiration and no write rights.
Mock tests use no provider account or actual token.

In the same local source checkout / private vault, owner creates a developer
session as in v0.5 and may use --github-ttl to limit the GitHub role independently
(up to the session expiration). Then use terminal-only token import from a
private 0600 file and explicit standing grant:

```sh
mcp-vault-admin import-cloudflare cf-read /private/path/token
mcp-vault-admin grant-cloudflare SESSION_ID cf-read ZONE_ID --ttl 300 --max-reads 5
```

Type GRANT READ after verifying exact scope. This grants the specific read
only; no per-read prompt inside the broker until 300 seconds or 5 reads.
The same session can call propose_change/execute_use under its separately
configured GitHub policy and cloudflare_zone_summary(zone_id) over stdio,
direct MCP Streamable HTTP, or paired relay. Cloudflare grants are immutable
and limited to 900 seconds/20 reads and session expiration. A demo-only
session can receive a separately granted Cloudflare read role, but cannot
gain GitHub publishing. Stop Cloudflare or Stop GitHub independently on the
owner UI; revoke session stops both. Revocation is not retroactive for
already claimed provider calls. Existing v0.5 roles without independent
GitHub expiration retain the original session lifetime (up to 15 minutes).

Live GitHub disposable-repository test prerequisites remain: independent
review in SECURITY-REVIEW.md, separate narrowly installed test GitHub App,
local-only key import, manually initialized test repo, independently verified
App/installation IDs, selected repo and pinned base SHA; limited code proposal
and verified feature branch/PR in provider UI. Do not claim the user's actual
MCP connector has been upgraded or that live publication works without this
test. No deployment or account mutation is part of v0.6 source testing.

Source provenance: v0.6 developed from local source commit 8510e02 (v0.5).
The user-reported GitHub publication of v0.5 had remote commit
528e063057bfe81bb160cb2489b4a64293b5218f; source and remote commit IDs need
not be identical. No remote Git push was performed by the source author.

Run `python -m unittest discover -s tests -v`: 28 tests including a genuine
Streamable HTTP MCP session carrying both service roles, mock Cloudflare
response/error/redirect, independent expiry/revocation and quota. Prior
GitHub, replay, relay and synthetic demo tests remain. No live services.

Cloudflare API references:
https://developers.cloudflare.com/api/zones/methods/get/
https://developers.cloudflare.com/fundamentals/api/reference/permissions/

## v0.7: Meta Business Suite reporting starter, three roles and queued receipts

The same MCP connection supports a separate Facebook Page follower summary.
This is a narrow Meta Graph API integration for a Page managed in Business
Suite, **not** a connection to all Business Suite functions. No Meta Ads API,
spend, publishing, DMs, post scheduling, Instagram or lead/customer data.
The sole operation is GET https://graph.facebook.com/v25.0/{page_id}?fields=id,followers_count
with the token in the Authorization header, never the URL. The connector returns
only the exact approved numeric Page ID and unsigned aggregate follower count;
omitted/invalid metrics fail, not silently zero. Redirects, mismatched Page IDs,
Graph error responses and arbitrary fields are rejected or ignored; no raw
provider payloads enter model context.

Meta version v25.0 is listed as supported until July 29, 2028 in the official
version schedule when researched. The Page object documents followers_count.
Before a real test the owner needs a Meta app and authorized Page access
token for the relevant Page. Meta documents Page read permissions including
pages_read_engagement, pages_read_user_content and pages_show_list in relevant
access modes, with additional app review, access level, business verification
and Page-task conditions depending on the app/asset. Use only the minimum
read permissions required by the actual approved use case; do not grant posting,
ads or messages permissions. This prototype does not issue OAuth tokens,
verify actual token scopes or perform app review. If Graph requires app
secret proof or a supported app configuration, fail closed and do not broaden
permissions. No actual Meta app or account accessed here.

From trusted private terminal on broker host, after independent review:

```sh
mcp-vault-admin import-meta meta-read /private/path/page-access-token
mcp-vault-admin grant-meta SESSION_ID meta-read PAGE_ID --ttl 300 --max-reads 5
```

Type GRANT READ to enable. The role is immutable for the session and limited
to 900 seconds/20 attempted reads or the parent session deadline. Call
meta_page_summary(page_id) over stdio, Streamable HTTP or paired relay. On the
same session, independent GitHub and Cloudflare permissions still apply.
Stop Meta, Stop Cloudflare and Stop GitHub independently; stop entire session
to block all future claims. A provider call already consumed/in flight cannot
be retroactively cancelled. Token storage is separate per provider; no raw
secret return. Provider-side expiry/revoke must be managed separately.

### Remote work receipts (paired relay only)

queue_meta_page_summary(page_id) and queue_execute(request_id) submit an
encrypted bounded-120-second envelope and return relay ID, expiry, queued and
execution_confirmed=false. relay_receipt_status(relay_id,expires) reports:

- queued_or_processing: mailbox has no authenticated answer yet; it cannot
  distinguish absent device, stalled worker, or in-flight provider call;
- response_received: decrypted reply from paired device; only succeeded
  outcome means execution_confirmed=true;
- expired_unconfirmed: response deadline passed, no proof of execute/no-execute;
- relay_unreachable or unavailable_unconfirmed: transport/auth/receipt could
  not be verified.

This is not durable long-running cloud execution. If Mac sleeps/offline
nothing executes there until an authorized device polls within deadline. Do
not retry a possibly executed publication on a fresh receipt. Inspect
provider and local request status after reconnect. No public relay deployed.
No direct MCP background connection to the vault while its machine is off.

### Phone-first owner controls and hosting walkthrough

Use the responsive owner web UI on a trusted local host; role rows show
expiry and budget and independent stop buttons. On a phone, access through
a deliberately configured private VPN/HTTPS connection (trusted certs,
approved hosts, private firewall). Do not expose owner UI or plain HTTP
outside loopback. No native mobile app, background push notification, MFA,
biometric unlock or visual device testing in this version.

For always-online remote work, use an owner-authorized trusted host for the
vault service AND the polling worker, not just an opaque relay. Install source
locally on that host, create a separate OS service account and private vault
directory, configure system service restart and monitoring, backup/restore,
certificate and patch lifecycle, then run the existing device worker on that
host. The worker's vault key and provider tokens become sensitive there; use
independent review before choosing a host. Existing relay remains encrypted
transport only; it does not hold the vault or execute calls. No host deployed
by this source work.

Token lifecycle: use provider-issued narrowly scoped tokens, short provider
expiry, separate opaque references. To rotate, revoke old provider token in
provider UI, stop associated broker roles, import replacement under a new
reference and create a new scoped session. Never overwrite a reference or
log/token paste into chat. Old ciphertext remains in SQLite and backups;
local secure deletion/rotation/unlock lifecycle are not implemented. Audit
only broker operations and retained metadata, not entire agent activity.
All v0.7 provider tests mock APIs; verify a disposable Page/account and secure
transport after reviewer sign-off. GitHub live disposable test, actual mobile
UI testing and remote host deployment still pending.

Official documentation:
- https://developers.facebook.com/docs/graph-api/reference/page/
- https://developers.facebook.com/docs/graph-api/changelog/versions/
- https://developers.facebook.com/docs/graph-api/guides/versioning/

Run `python -m unittest discover -s tests -v` (33 synthetic tests). Retains
the v0.6 demo and includes actual Streamable HTTP MCP session crossing all
three scoped roles and a separate real HTTP loopback relay receipt test.

## v0.8: Meta account and campaign reports, Instagram aggregate, local ad plan

New read-only tools use separate encrypted references and role budgets:
- meta_ads_summary(resource_id): one exact numeric ad account ID; GET
  /v25.0/act_{id}/insights, account level, last_7d, one aggregate row.
- meta_campaign_summary(resource_id): owner-approved exact "account:campaign"
  pair; GET /v25.0/{campaign}/insights, campaign level, last_7d, response must
  match both IDs. Reject incomplete/paginated multiple rows rather than
  presenting partial totals. Returns spend as validated decimal text (no
  floating point rounding), currency as uppercase 3-character provider code,
  impressions and clicks as bounded integers; no account or campaign name,
  audience, ads creative, customer data, URL or raw errors.
- instagram_summary(resource_id): one owned Instagram professional account
  numeric ID; Graph Facebook Login path /v25.0/{id}?fields=id,followers_count.
  This is not the Instagram Login API flow. Return only numeric count and ID.
  Actual account/access requirements must be verified in the disposable test.
- draft_meta_campaign(account_id,objective,budget_minor,currency): local-only
  durable plan under an active account reporting role and its budget. Returns
  planned_status PAUSED, creation_allowed false, provider_mutation false.
  Valid objective enum, positive bounded proposed daily budget, syntactically
  valid currency code. **No Meta campaign was created, paused or funded.**
  Currency and billing are still unverified; owner reviews next-check list.
  No API token with advertising write rights is requested or needed.

For Ads reports obtain a narrowly authorized read token with ads_read for
the exact account only; do not request ads_management. Instagram professional
account via Facebook Login requires appropriate account linkage, app permission
and Page access under Meta's approved use case (verify instagram_basic and
other actual prerequisites at enrollment). Scope verification and token OAuth
are not implemented; do not use a broad business token. As always import
privately into separate provider references:

```sh
mcp-vault-admin import-meta_ads ads /private/token
mcp-vault-admin grant-meta_ads SESSION_ID ads AD_ACCOUNT_ID
mcp-vault-admin import-meta_campaign campaign /private/campaign-token
mcp-vault-admin grant-meta_campaign SESSION_ID campaign AD_ACCOUNT_ID:CAMPAIGN_ID
mcp-vault-admin import-instagram ig /private/ig-token
mcp-vault-admin grant-instagram SESSION_ID ig IG_BUSINESS_ID
```

All three grant commands require GRANT READ and share 300-second default
lifetime/5 attempts, max 900s/20, parent session expiry also enforced.
The Ads draft is local, not a provider mutation; it consumes the Ads role
budget. No native Instagram login, general Business Suite automation,
publishing, scheduling, creative upload, ad-set creation, ad budget change,
messaging or activation exists. Future bounded features should be separately
scoped: read-only performance reports first, then owner-reviewed content/
creative drafts, exact account/ad-set/budget/currency verification and paused
provider creation only with explicit authorization, then distinct activation/
schedule permission, hard spend caps and revocation. No generic Graph proxy.

Official reference:
https://developers.facebook.com/docs/graph-api/reference/adaccount/insights/
https://developers.facebook.com/docs/marketing-api/reference/ad-campaign-group/insights/v17.0/
https://developers.facebook.com/docs/graph-api/reference/shadow-ig-user/
https://developers.facebook.com/docs/marketing-api/insights/
Graph v25 is pinned; verify the exact endpoint/schema with test assets and
approved scopes before live use. Tests use synthetic only.

### Credential retirement and replacement
Owner private terminal only:
`mcp-vault-admin retire-key PROVIDER REF`, type RETIRE. Provider names github,
cloudflare, meta, meta_ads, meta_campaign, instagram. Deletes only that local
encrypted provider key row, retires the reference permanently, stops linked
roles and blocks pending grants. For GitHub signing references, both developer
policies and pre-staged jobs are invalidated. This does NOT securely erase
database pages, backups or revoke a provider token/key remotely, nor undo calls
already claimed. Revoke in the actual provider UI separately. To replace:
import a fresh provider token under a new reference, create a new authorized
session and grant anew. No automatic credential refresh or permission reuse.

### Private always-online host template (not deployed or container-tested)
Dockerfile builds non-root UID 10001, private state directory, dropped Linux
capabilities, readonly app filesystem in compose.private.yaml. It binds owner
listener only to host loopback; no public ports, secrets or external resources
configured. Linux host-network template only. Do not run on an untrusted host.
Build with `docker compose -f compose.private.yaml build`. Initialize privately
using `docker compose -f compose.private.yaml run --rm vault --directory /state --key-provider dev-file init`;
then `docker compose -f compose.private.yaml up -d`. Check volume UID/permissions
and local listener before using. Owner token displayed only at private init.
For always-online work separately configure trusted paired device worker on
that host against the same vault state; keep owner UI behind private authenticated
VPN/HTTPS or local terminal. Relay is opaque, not executor. No Docker runtime
available in source environment, no image built and no deployment verified.
Owner token unlock/MFA, encryption key separation, network exposure and
backup/security review remain required before real use.

### Disposable live onboarding gates
1. Independent review of source, permissions, transport, logging and key storage.
2. GitHub: create disposable private repo with initialized README, separate
   app installed only there, exact contents/PR permissions, private key local,
   immutable base SHA and low-budget developer role. Confirm branch/PR and
   provider-side token revocation via UI. Never test on user's actual repository
   without separate scope confirmation.
3. Cloudflare: dedicated disposable/test zone, Zone Read only and short expiry;
   compare status with dashboard, revoke and verify no further reads.
4. Meta: dedicated test assets and test app, Page read only, Ads account read
   only, Instagram professional account read only; no real spend. Compare last
   7-day aggregate to Ads Manager date/timezone, validate account/campaign/
   currency and empty-data semantics. Revoke at provider and broker.
5. Always-online private host: owner-authorized host, TLS/VPN and separate
   user; test synthetic workflow from actual MCP client then disconnect user
   device, verify host executor location and bounded receipt. No live credentials
   until gates pass. No third-party setup performed by this source release.

Run `python -m unittest discover -s tests -v`: 36 tests in this source run,
including account/campaign aggregate, malformed/redirect/paged responses,
Instagram output sanitization, retire/replace isolation, local draft with
zero network calls, and prior actual MCP/relay tests.

## v0.9: local-first hardened key provider, explicit deployment boundary

Start with a source checkout and Python 3.11+ virtual environment; after
installing the local package, run **mcp-vault-demo** (or python -m vault.demo).
It creates isolated temporary synthetic state, exercises actual HTTP request,
preapproval rejection, owner approval, execution, replay rejection and audit
verification, then removes temporary state. No credentials or network providers
are used. No browser or server needs to remain running.

On macOS, install the optional explicit Keychain dependency from source:
```sh
python -m venv .venv
source .venv/bin/activate
pip install -e '.[macos]'
mcp-vault --directory ~/.mcp-vault-v09 init
mcp-vault --directory ~/.mcp-vault-v09 serve
```
Use a **new directory**; do not copy the demo or earlier master.key. Default
master provider is macos-keychain. The app explicitly instantiates Python
keyring.backends.macOS.Keyring, not automatic backend detection. It stores
one random AES-256 master key in Keychain, keyed by the canonical vault path.
No key is written into command arguments or printed. A persisted HMAC key
check and provider identity must match on every startup; denied, missing,
wrong or changed backend refuses startup. No file fallback. A lock coordinates
initialization; database and legacy key permissions checked. Directory move,
copy or restore needs separate key recovery design, not an automatic migration.
Actual Keychain execution and ACL/unlock behavior need a macOS-specific
acceptance test; Linux suite uses an injectable synthetic backend.

Open owner UI loopback in trusted private browser, enter owner token privately,
register agent, create expiring session; session token is hidden until explicit
reveal. Import real provider keys only after independent security gates,
using trusted terminal commands with same --directory (and default Keychain).
Role grants can be made in owner UI: provider, session ID, imported opaque
key reference, exact resource ID, TTL and read budget, confirm. Existing
GitHub developer policy remains private-terminal only. No token import through
owner UI for providers. Read-role changes still require the privileged owner
bearer; agent session token rejected.

Dev-file is explicitly selected only for synthetic work, including the
Linux container template and legacy demo upgrade. Runtime default local
executor refuses actual provider operations with this provider. Tests inject
mock executor/transport explicitly. It is not an acceptable real-token store.
Legacy dev-file databases authenticate the first audit entry before provider
binding; old state and receipts remain limited and backup/rollback not solved.
Do not migrate existing real credentials by copying master files; revoke
old provider credentials/roles, start fresh Keychain vault, import replacements
after review. Secure physical erasure, key rotation and automatic migrations
are not implemented.

Cloud-ready means a fixed local execution interface now routes provider methods
through LocalExecutor, injectable for tests or future design. There is **no**
remote confidential-computing/attested executor, TEE, enclave, HSM, remote
key release, cloud key provider or live always-online host. Keychain is OS
credential storage, not a secure enclave; symmetric key and decrypted provider
credentials exist in normal process memory during operation. Python keyring
docs warn that another script using the same Python identity may access the
stored Keychain entry; review Keychain Access ACLs, trusted user/process
separation, and deny behavior before any real key. Owner bearer is not MFA
or biometric authentication. A phone owner UI is responsive web, not a native
app or verified device integration. No public endpoint.

Disposable-provider onboarding remains exactly the security review checklist:
new private GitHub repo and separately scoped app, read-only test zone,
Meta test Page/Ads and Instagram assets, one approved role at a time;
first synthetic demo, then actual Keychain restart/deny/missing-key and
role/revocation verification, then independent review before real credentials.
No provider setup or Mac changes in this release.

Source for macOS keyring backend:
https://keyring.readthedocs.io/en/stable/
40 tests passed in author Linux run, including mocked Keychain, dev-file
network denial and synthetic first-run. No independent audit or production
readiness claim.
