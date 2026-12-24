# ADR 0001: Local-first delegated execution

Date: 2026-12-24  
Status: accepted direction; cloud phase not implemented

## Context
Agents need permission to perform structured work on independent services without inheriting reusable provider secrets. Repeated manual approval for every routine authorized action undermines delegated execution, while broad API access creates avoidable risk.

## Decision
- Local vault owns provider credentials and enforces per-service, asset-specific, bounded and revocable roles. Manual approval is an option for higher-risk actions; standing permission is limited by policy.
- Expose narrow MCP operations and filtered results, not generic token retrieval, arbitrary HTTP or shell access.
- Verify the local macOS edition and a disposable live-provider workflow first. OS Keychain is not TEE; process memory and same-user compromise remain risks.
- Design any later always-online cloud executor around independent review, confidential computing, attested key release, credential lifecycle and explicit owner controls. Relay is transport, not trusted execution.
- Preserve distinct evidence for unit tests, real local MCP, real provider calls, remote ChatGPT, mobile owner controls and cloud execution.

## Consequences
The owner need not review each permitted routine call. Connectors must implement their own permission validation, response filtering and revocation boundaries. The local host needs to be online for local execution; no claim of cloud TEE or production-grade security in v0.9.
