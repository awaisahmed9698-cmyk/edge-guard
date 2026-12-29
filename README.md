# EdgeGuard

[![Listed in ToolIndex](https://toolindex.org/badges/edge-guard-757b2183.svg)](https://toolindex.org/tools/edge-guard-757b2183/)

Strict TypeScript, Node.js 20+ LTS, ESM security auditing with native Node APIs and zero runtime dependencies.

## Developer quickstart

```bash
npx --yes @awaisahmed9698/edge-guard scan https://example.com --demo
```

The offline demo completes in about 5 seconds and demonstrates leak radar, BaaS/MCP probing, TLS/header auditing, remediation synthesis, SARIF/reporting, and zero-retention wipe behavior. No target is contacted in demo mode.

## Attack-Path Graph + Blast-Radius

```text
EdgeGuard Attack-Path Graph
├─ chain-1
│  ├─ Public JS Source Map
│  ├─ Active Leaked Key
│  ├─ Open BaaS/MCP Endpoint
│  └─ Blast Radius: customer data + privileged capability
```

The report also embeds a Mermaid.js diagram:

```mermaid
flowchart LR
  N0["Public JS Source Map"] --> N1["Active Leaked Key"]
  N1 --> N2["Open BaaS/MCP Endpoint"]
  N2 --> N3["Blast Radius"]
```

Every finding receives `financialRisk`, `dataExposureScope`, and `complianceImpact`, plus copy-paste remediation code.

## Zero-Retention Auto-Delete guarantee

EdgeGuard performs an automatic logical wipe after report generation or verified handoff:

- fetched resource buffers are overwritten with `0x00`
- temporary files are overwritten with `0x00` and unlinked
- context arrays are cleared
- report/graph strings are cleared from the context
- the wipe confirmation prints a SHA-256 cryptographic receipt

JavaScript strings are immutable; EdgeGuard cannot physically erase earlier string storage from the V8 heap. The guarantee is logical zero-retention for EdgeGuard-managed context data, not a claim of physical heap scrubbing.

## Enterprise Security Suite

EDGE-GUARD pairs with **SAFE-PATCH** through SARIF v2.1.0:

- EDGE-GUARD discovers external attack paths and emits SAFE-PATCH-compatible `MCP-001`..`MCP-005` and `OWASP-*` rule IDs.
- SAFE-PATCH consumes SARIF findings, generates patches, and validates remediation.
- The shared SARIF result properties carry original rule IDs, active status, blast radius, financial risk, and remediation code.

```bash
npx @awaisahmed9698/edge-guard scan https://example.com --format sarif --out edge-guard.sarif
```

## CLI

```bash
npx @awaisahmed9698/edge-guard scan <url> [--demo] [--format json|sarif|markdown]
  [--out <path>] [--fail-on low|medium|high|critical]
  [--handoff-email <email>] [--handoff-webhook <url>]
  [--auto-delete=true|false] [--mcp]
```

Email handoff uses `EDGE_GUARD_SMTP_HOST`, `EDGE_GUARD_SMTP_PORT`, `EDGE_GUARD_SMTP_USER`, `EDGE_GUARD_SMTP_PASS`, `EDGE_GUARD_SMTP_FROM`, and optional `EDGE_GUARD_SMTP_SECURE=true`.

## Verified Live Verification Report (v0.1.3)

### Real public target smoke test

The live `https://example.com` audit was executed with Node.js 20.19.5 LTS through `npx --yes -p node@20.19.5 node dist/modules/01-cli-mcp-entry.js scan https://example.com`. The current environment's Node.js 26.15.1 runtime uses a newer native-fetch custom-dispatcher handler API that is incompatible with this v0.1.3 dispatcher; the exact current-`node` command returned `fetch failed`, while the supported Node.js 20.19.5 LTS runtime completed cleanly with exit code 0.

Verified live results:

- Real DNS lookup IP pinning completed.
- TLS certificate expiration verification completed without an expiration finding.
- Missing HSTS (`TLS-HEADER-001`) and missing CSP (`TLS-HEADER-002`) were detected as active medium findings.
- External Safety Score: `86/100`.
- Zero-Retention wipe receipt: `SHA256:7e689a4b28a0b9095a4b7652b28455e1ec737691b28531ffd6960d568ff60d31`.

### Isolated staging app simulation

The chosen non-destructive context harness exercised modules 03–08 against `https://staging.example.invalid/`. Module 01/02 were verified separately by the live public target and module health checks; module 02's private/loopback SSRF block was intentionally not bypassed.

The synthetic staging app exposed:

- A public JS bundle and `.js.map` source map with a runtime-generated synthetic `ACTIVE` Anthropic credential and shadow URL `https://api-staging.example.invalid`.
- `/mcp` with a privileged `write_file` tool and hidden prompt-injection text.
- Missing CSP/HSTS and wildcard CORS `*`.
- Unauthenticated Supabase REST and GraphQL introspection surfaces.

Verified staging results:

- 25 findings before zero-retention wipe.
- 22 active findings.
- 4 `VIBE-LEAK-001` findings from the synthetic source-map credential.
- 25 Attack-Path Graph chains.
- 20-line executive terminal summary with grouped findings and top 3 critical chains.
- Blast-Radius estimates attached to findings/chains.
- SARIF v2.1.0 export valid with SAFE-PATCH-compatible `MCP-001`, `MCP-003`, and `OWASP-A01:2021` / `OWASP-A02:2021` / `OWASP-A05:2021` rule IDs.
- Managed resource buffers verified as `0x00`-filled.
- Temporary report file verified zero-filled, unlinked, and absent.
- SHA-256 zero-retention receipt: `SHA256:0bc0e4257b1efb83d9a9667c392c384876e550df8645f3513df9b8a01dd37124|ZEROED_FILE:fd08be957bda07dc529ad8100df732f9ce12ae3e42bcda6acabe12c02dfd6989`.

### Unit tests

`npm test` passed `7/7` tests with 0 failures.
