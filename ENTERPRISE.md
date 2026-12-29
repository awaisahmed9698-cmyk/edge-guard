# EDGE-GUARD CISO & Acquisition One-Pager

## Zero-server architecture

EDGE-GUARD runs locally or in a customer-controlled Node.js process. It uses native Node APIs, has zero runtime dependencies, and sends no scan data to an EDGE-GUARD server.

## Zero-retention compliance

After report generation or verified handoff, EdgeGuard overwrites managed buffers with `0x00`, zero-fills temporary files and unlinks them, clears context arrays and report strings, and prints a SHA-256 wipe receipt. JavaScript string storage is immutable; the guarantee is logical zero-retention for EdgeGuard-managed context, not physical V8 heap scrubbing.

## Attack-Path Graph + Blast-Radius intelligence

The unified graph maps public source/endpoints to leaked keys, open BaaS/MCP capabilities, and blast radius. Every finding receives financial risk, data exposure scope, and compliance impact. The report includes terminal ASCII, Mermaid.js, a blast-radius matrix, and copy-paste remediation code.

## SAFE-PATCH enterprise workflow

SARIF v2.1.0 output maps findings to SAFE-PATCH-compatible `MCP-001`..`MCP-005` and `OWASP-*` rule IDs. SAFE-PATCH can consume the shared SARIF findings, create patches, and validate closure.

## Commercial licensing

The BSL 1.1 Licensed Work permits free non-production developer evaluation, internal development, testing, research, education, and assessment. Commercial production, hosted production, managed security services, and paid product use require a written enterprise production license from the Licensor. Enterprise terms can include support, warranty, indemnity, deployment, and audit requirements negotiated in writing.
