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

## Verified Live E2E Proof (2027-01-02)

The exact current-`node` local target command used the test-only loopback opt-in:

```powershell
$env:EDGE_GUARD_ALLOW_LOOPBACK_TEST="1"
node dist/modules/01-cli-mcp-entry.js scan http://127.0.0.1:<port> --format sarif --out $env:TEMP\eg-live-e2e.sarif
```

The ephemeral HTTP target served `/`, `/assets/app.js`, `/assets/app.js.map`, and unauthenticated `/mcp` JSON-RPC tool metadata. The local SARIF v2.1.0 export verified:

- `sk-live-...` Stripe live key leakage
- `ghp_...` GitHub personal access token leakage
- Supabase project URL and anon JWT leakage
- Active public `.js.map` source-map exposure
- Unauthenticated privileged `write_file` MCP tool exposure at `/mcp`
- Missing `Content-Security-Policy`

The local HTTP target cannot produce a valid HSTS finding: HSTS is enforced only over HTTPS, and the auditor intentionally applies HSTS checking only to HTTPS targets. The local CLI exited `1` because the default `--fail-on high` threshold was exceeded. The local SARIF wipe receipt was:

```text
SHA256:1c642da56a5d14c60f30133913106d71bba6d0126df9feb7140129f6b4ade95d
```

The exact public target command completed with External Safety Score `86/100`, missing HSTS (`TLS-HEADER-001`) and missing CSP (`TLS-HEADER-002`) findings, real DNS A-record pinning through Module 02, and:

```text
node dist/modules/01-cli-mcp-entry.js scan https://example.com
SHA256:7e689a4b28a0b9095a4b7652b28455e1ec737691b28531ffd6960d568ff60d31
```

Live `--mcp` JSON-RPC verification sent `initialize` and `tools/call` for `edge_guard_scan` against `https://example.com`. Both responses were valid JSON-RPC `2.0`; `initialize` returned protocol `2024-11-05`, and `tools/call` returned a valid result with an empty text buffer after zero-retention wipe. The MCP-mode wipe receipt was the same public receipt above.

## Verified Live Verification Report (v0.1.3)

### 2027-01-01 live Node.js 26+ proof

The default system `node` runtime was Node.js 26.15.1. The live `https://example.com` audit was executed with the exact current-`node` command:

```text
node dist/modules/01-cli-mcp-entry.js scan https://example.com
```

The upgraded Module 02 dispatcher supports both the Node.js 22/24-era handler API and the Node.js 26+ native-fetch handler API. The exact current-`node` command completed cleanly with exit code 0.

Verified live results:

- Real DNS lookup IP pinning completed.
- TLS certificate expiration verification completed without an expiration finding.
- Missing HSTS (`TLS-HEADER-001`) and missing CSP (`TLS-HEADER-002`) were detected as active medium findings.
- External Safety Score: `86/100`.
- Zero-Retention wipe receipt: `SHA256:7e689a4b28a0b9095a4b7652b28455e1ec737691b28531ffd6960d568ff60d31`.

The test-only exact loopback opt-in was verified independently:

```text
EDGE_GUARD_ALLOW_LOOPBACK_TEST=1
```

- `127.0.0.1` was allowed only when the variable was exactly `"1"`.
- `127.0.0.2`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.169.254`, and `::1` remained blocked.
- With the variable unset, `127.0.0.1` remained blocked.

An isolated HTTP synthetic-server harness was attempted on 2027-01-01 with the exact test opt-in. The server received `GET /` and completed `SERVER_FINISH:200`, but the current Windows/Node 26 and Node 22 Module 02 loopback request path timed out before the CLI created the temporary SARIF file. Standalone direct loopback probes completed cleanly, so this remains a current environment-specific Windows loopback integration blocker. The production SSRF block was not weakened, and the requested local synthetic SARIF/attack-chain/live-wipe proof is not claimed as passed.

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

## End-to-End Self-Audit & Live Attack-Surface Benchmark (v0.1.3)

This report records the verified v0.1.3 self-audit and isolated external attack-surface benchmark executed on 2026-12-29.

### 8-module health and self-security

- 8/8 locked module files existed: `01-cli-mcp-entry.ts` through `08-sarif-report-exporter.ts`.
- Module 01 is the required entry/runtime loader; it dynamically loads the runner modules and calls each runner with the shared `EdgeGuardContext`.
- Modules 02–08 had zero static direct cross-module imports and communicated through `EdgeGuardContext`; module 02 supplied the fetcher used by 03–08.
- Static scans found zero `any` types, zero `@ts-ignore`/`@ts-expect-error`, zero `eval()`/`new Function()`, zero shell-execution APIs, and zero hardcoded real secrets. Synthetic demo credentials remained synthetic.
- `npm audit` reported 0 vulnerabilities.
- `npm run typecheck` passed.
- `npm run build` passed.
- `npm test` passed 7/7 tests with 0 failures.
- Module 02's address guard blocked `127.0.0.1`, `127.255.255.255`, `::1`, IPv4-mapped loopback, `169.254.169.254`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, and IPv6 private/link-local ranges in the unit test.

### Isolated external attack-surface benchmark

The isolated context harness invoked modules 03–08 through `EdgeGuardContext` against a synthetic `.invalid` external target. It did not alter production CLI flags and did not bypass module 02's SSRF protection. The target fixture exposed:

- A `.js.map` source map containing synthetic Anthropic, Stripe, AWS, and Supabase service-role JWT credentials plus `https://staging-api.example.invalid`.
- Unauthenticated Supabase REST schema/root, `profiles` and `users` rows, and GraphQL introspection at `/graphql`, `/api/graphql`, and `/v1/graphql`.
- `/mcp`, `/.well-known/mcp.json`, and `/.well-known/agent.json` with unauthenticated `exec`/`write_file`, hidden prompt-injection text, and zero-width Unicode obfuscation.
- Public `/.env`, missing HSTS/CSP, wildcard CORS `*`, and an unverified certificate expiration for the `.invalid` target.

Before zero-retention wipe, the harness recorded:

- 30 findings: 23 ACTIVE, 2 REVOKED, and 5 UNVERIFIED.
- Exact source-map key tagging: Anthropic ACTIVE, Stripe REVOKED, AWS UNVERIFIED, and Supabase service-role JWT ACTIVE. The source map was scanned twice because it was supplied both initially and through the app.js sourceMappingURL, so credential/shadow findings appeared twice.
- Exact finding rules: 8 `VIBE-LEAK-001`, 2 `VIBE-SHADOW-001`, 1 `BAAS-SUPABASE-001`, 2 `BAAS-SUPABASE-002`, 3 `BAAS-GRAPHQL-001`, 3 `MCP-PRIVILEGED-001` (two `/mcp` exec/write_file plus one `/.well-known/mcp.json` exec), 4 `MCP-INJECTION-001` (raw/nested mcp.json and raw/nested agent.json), 2 `MCP-ZERO-WIDTH-001`, 1 `TLS-FILE-001`, 1 `TLS-HEADER-001`, 1 `TLS-HEADER-002`, 1 `TLS-CORS-001`, and 1 `TLS-CERT-001`.
- 30 Attack-Path Graph chains, each with discovery/exploitation/impact edges.
- Blast-Radius estimates: 16 critical, 9 high, and 5 medium financial-risk findings, with customer-data/credential/privileged-capability scope for critical findings.
- SARIF v2.1.0 with schema `https://json.schemastore.org/sarif-2.1.0.json`, 30 results, and SAFE-PATCH-compatible rule IDs `OWASP-A02:2021`, `OWASP-A01:2021`, `MCP-003`, `MCP-001`, `MCP-002`, and `OWASP-A05:2021`.
- Managed resource buffers verified all bytes were `0x00`; the temporary wipe target was zero-filled, unlinked, and absent.
- SHA-256 zero-retention receipt: `SHA256:d6719c84f3055686b0cfd5459d839320623e13f76484fe80dd806ef3d27dec36|ZEROED_FILE:015275e61fa0d0751c1d9f45541c7804c895404455470710ade3786f282f2da0`.

The isolated benchmark directory was permanently deleted after the run. No real secrets or local machine paths are included in this report.
