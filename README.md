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
