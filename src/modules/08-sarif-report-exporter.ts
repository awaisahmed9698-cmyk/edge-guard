import { createHash, randomUUID } from "node:crypto";
import { readFile, unlink, writeFile } from "node:fs/promises";
import { createConnection } from "node:net";
import { connect as tlsConnect } from "node:tls";
import type { Socket } from "node:net";
import type { TLSSocket } from "node:tls";
import { stderr, stdout } from "node:process";
import type {
  EdgeGuardContext,
  Finding,
  OutputFormat,
  Severity,
  ZeroRetentionReceipt,
} from "../types/context.js";

const severityRank: Readonly<Record<Severity, number>> = {
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

interface SarifRule {
  readonly id: string;
  readonly name: string;
  readonly shortDescription: { readonly text: string };
}

function mapRuleId(ruleId: string): string {
  if (ruleId.startsWith("MCP-INJECTION")) {
    return "MCP-001";
  }
  if (ruleId.startsWith("MCP-ZERO")) {
    return "MCP-002";
  }
  if (ruleId.startsWith("MCP-PRIVILEGED")) {
    return "MCP-003";
  }
  if (ruleId.startsWith("MCP-DANGEROUS")) {
    return "MCP-004";
  }
  if (ruleId.startsWith("MCP")) {
    return "MCP-005";
  }
  if (ruleId.startsWith("BAAS")) {
    return "OWASP-A01:2021";
  }
  if (ruleId.startsWith("VIBE")) {
    return "OWASP-A02:2021";
  }
  if (ruleId.startsWith("TLS")) {
    return "OWASP-A05:2021";
  }
  return "OWASP-A09:2021";
}

function sarifLevel(severity: Severity): "note" | "warning" | "error" {
  if (severity === "critical" || severity === "high") {
    return "error";
  }
  if (severity === "medium") {
    return "warning";
  }
  return "note";
}

function safetyScore(findings: readonly Finding[]): number {
  let deductions = 0;
  for (const finding of findings) {
    const base = finding.severity === "critical"
      ? 24
      : finding.severity === "high"
        ? 14
        : finding.severity === "medium"
          ? 7
          : 3;
    const statusMultiplier = finding.activeStatus === "ACTIVE" ? 1 : finding.activeStatus === "REVOKED" ? 0.25 : 0.5;
    deductions += base * statusMultiplier;
  }
  return Math.max(0, Math.min(100, Math.round(100 - deductions)));
}

function executiveSummary(context: EdgeGuardContext): string {
  const active = context.findings.filter((finding) => finding.activeStatus === "ACTIVE").length;
  const critical = context.findings.filter((finding) => finding.severity === "critical").length;
  const revoked = context.findings.filter((finding) => finding.activeStatus === "REVOKED").length;
  const score = context.safetyScore;
  return `CISO Executive Risk Summary: External Safety Score ${score}/100. ${active} active findings, ${critical} critical findings, and ${revoked} revoked credentials. `
    + (score < 50
      ? "Immediate executive intervention and credential/backend containment are required."
      : score < 75
        ? "Material external exposure requires prioritized remediation and ownership."
        : "Exposure is limited, but unresolved findings require tracking and verification.");
}

function sarif(context: EdgeGuardContext): string {
  const ruleMap = new Map<string, SarifRule>();
  for (const finding of context.findings) {
    const id = mapRuleId(finding.ruleId);
    ruleMap.set(id, {
      id,
      name: id,
      shortDescription: { text: finding.blastRadius },
    });
  }
  const rules = [...ruleMap.values()];
  return JSON.stringify({
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [{
      tool: {
        driver: {
          name: "EdgeGuard",
          informationUri: "https://github.com/edge-guard",
          rules,
        },
      },
      results: context.findings.map((finding) => ({
        ruleId: mapRuleId(finding.ruleId),
        level: sarifLevel(finding.severity),
        message: { text: finding.remediation },
        properties: {
          originalRuleId: finding.ruleId,
          activeStatus: finding.activeStatus,
          blastRadius: finding.blastRadius,
          blastRadiusEstimate: finding.blastRadiusEstimate,
          remediationCode: finding.remediationCode,
        },
      })),
    }],
  }, null, 2);
}

function markdown(context: EdgeGuardContext): string {
  const matrix = context.findings.map((finding) =>
    `| ${finding.severity} | ${finding.ruleId} | ${finding.activeStatus} | ${finding.blastRadiusEstimate?.financialRisk ?? "unknown"} | ${finding.blastRadiusEstimate?.dataExposureScope ?? "unknown"} | ${finding.blastRadiusEstimate?.complianceImpact ?? "unknown"} |`,
  ).join("\n");
  return `# EdgeGuard External Safety Report

Target: ${context.targetUrl}

## CISO Executive Risk Summary
${executiveSummary(context)}

## External Safety Score
${context.safetyScore}/100

## Attack-Path Graph
\`\`\`mermaid
${context.mermaidDiagram ?? "flowchart LR\n  Empty[No attack paths]"}
\`\`\`

## Blast-Radius Matrix
| Severity | Rule | Status | Financial Risk | Data Exposure Scope | Compliance Impact |
|---|---|---|---|---|---|
${matrix}

## Findings and Copy-Paste Remediation
${context.findings.map((finding) => `### ${finding.ruleId} — ${finding.severity}
${finding.remediation}

\`\`\`text
${finding.remediationCode ?? "# No remediation code generated"}
\`\`\``).join("\n\n")}

## Terminal ASCII Tree
\`\`\`text
${context.terminalAscii ?? "No attack paths"}
\`\`\`
`;
}

function jsonReport(context: EdgeGuardContext): string {
  return JSON.stringify({
    targetUrl: context.targetUrl,
    safetyScore: context.safetyScore,
    cisoExecutiveRiskSummary: executiveSummary(context),
    findings: context.findings,
    attackGraph: context.attackGraph,
    attackPathChains: context.attackPathChains,
    mermaidDiagram: context.mermaidDiagram,
    terminalAscii: context.terminalAscii,
    zeroRetentionReceipt: context.zeroRetentionReceipt,
  }, null, 2);
}

function terminalSummary(context: EdgeGuardContext): string {
  const grouped = new Map<string, { readonly count: number; readonly severity: Severity; readonly active: boolean }>();
  for (const finding of context.findings) {
    const current = grouped.get(finding.ruleId);
    grouped.set(finding.ruleId, {
      count: (current?.count ?? 0) + 1,
      severity: current !== undefined && severityRank[current.severity] >= severityRank[finding.severity]
        ? current.severity
        : finding.severity,
      active: (current?.active ?? false) || finding.activeStatus === "ACTIVE",
    });
  }
  const topFindings = [...grouped.entries()]
    .sort((left, right) => severityRank[right[1].severity] - severityRank[left[1].severity])
    .slice(0, 3);
  const chains = context.attackPathChains.slice(0, 3);
  const lines = [
    "EDGE-GUARD v0.1.3 — External Attack-Surface & MCP Edge Audit",
    "",
    `Target: ${context.targetUrl}`,
    `External Safety Score: ${context.safetyScore}/100`,
    "SHA-256 Zero-Retention Wipe: SHA256:PENDING",
    "",
    "TOP FINDINGS (grouped by ruleId)",
  ];
  for (const [ruleId, group] of topFindings) {
    lines.push(`  ${group.count}x ${ruleId} | ${group.severity.toUpperCase()} | ${group.active ? "[ACTIVE]" : "[UNVERIFIED]"}`);
  }
  while (lines.length < 10) {
    lines.push("  No additional finding");
  }
  lines.push("", "CLEAN ASCII ATTACK-PATH GRAPH (TOP 3)");
  for (let index = 0; index < 3; index += 1) {
    const chain = chains[index];
    if (chain !== undefined) {
      lines.push(`  ${index + 1}. Source Map / Leak -> Active Key -> Open BaaS/MCP -> ${chain.blastRadiusEstimate.financialRisk.toUpperCase()} Blast Radius`);
    } else {
      lines.push(`  ${index + 1}. Source Map / Leak -> Active Key -> Open BaaS/MCP -> Blast Radius`);
    }
  }
  lines.push("", "ZERO-RETENTION AUTO-DELETE");
  lines.push("  Managed buffers zero-filled | temporary files zero-filled/unlinked");
  lines.push("  Context arrays cleared | logical RAM wipe receipt generated");
  lines.push("  JavaScript strings are immutable; physical V8 heap scrubbing is not claimed.");
  return lines.join("\n");
}

function render(context: EdgeGuardContext, format: OutputFormat): string {
  if (format === "sarif") {
    return sarif(context);
  }
  if (format === "markdown") {
    return markdown(context);
  }
  if (context.cliOptions.formatExplicit !== true) {
    return terminalSummary(context);
  }
  return jsonReport(context);
}

async function deliverWebhook(context: EdgeGuardContext, body: string): Promise<void> {
  const url = context.cliOptions.handoffWebhook;
  const fetchResource = context.fetchResource;
  if (url === undefined || fetchResource === undefined) {
    return;
  }
  const response = await fetchResource(url, "POST", {
    "Content-Type": "application/json",
  }, Buffer.from(body));
  if (response.status < 200 || response.status >= 300) {
    throw new Error(`Webhook delivery failed with HTTP ${response.status}`);
  }
}

function readResponse(socket: Socket | TLSSocket): Promise<string> {
  return new Promise((resolve, reject) => {
    let buffer = "";
    const onData = (chunk: Buffer | string): void => {
      buffer += chunk.toString();
      const lines = buffer.split("\r\n");
      const last = lines[lines.length - 2] ?? "";
      if (/^\d{3} /.test(last)) {
        cleanup();
        resolve(buffer.trimEnd());
      }
    };
    const onError = (error: Error): void => {
      cleanup();
      reject(error);
    };
    const cleanup = (): void => {
      socket.off("data", onData);
      socket.off("error", onError);
    };
    socket.on("data", onData);
    socket.once("error", onError);
  });
}

async function command(socket: Socket | TLSSocket, value: string): Promise<string> {
  if (value !== "") {
    socket.write(`${value}\r\n`);
  }
  return readResponse(socket);
}

async function deliverEmail(context: EdgeGuardContext, body: string): Promise<void> {
  const recipient = context.cliOptions.handoffEmail;
  if (recipient === undefined) {
    return;
  }
  const host = process.env["EDGE_GUARD_SMTP_HOST"];
  const portValue = process.env["EDGE_GUARD_SMTP_PORT"];
  const user = process.env["EDGE_GUARD_SMTP_USER"];
  const pass = process.env["EDGE_GUARD_SMTP_PASS"];
  const from = process.env["EDGE_GUARD_SMTP_FROM"];
  if (host === undefined || portValue === undefined || user === undefined || pass === undefined || from === undefined) {
    throw new Error("Email handoff requires EDGE_GUARD_SMTP_HOST, PORT, USER, PASS, and FROM");
  }
  const port = Number.parseInt(portValue, 10);
  if (!Number.isInteger(port) || port <= 0) {
    throw new Error("Invalid EDGE_GUARD_SMTP_PORT");
  }
  const secure = process.env["EDGE_GUARD_SMTP_SECURE"] === "true";
  const socket: Socket | TLSSocket = secure
    ? tlsConnect({ host, port, servername: host, rejectUnauthorized: true })
    : createConnection({ host, port });
  await new Promise<void>((resolve, reject) => {
    socket.once("connect", resolve);
    socket.once("secureConnect", resolve);
    socket.once("error", reject);
  });
  await readResponse(socket);
  await command(socket, "EHLO edge-guard");
  await command(socket, "AUTH LOGIN");
  await command(socket, Buffer.from(user).toString("base64"));
  await command(socket, Buffer.from(pass).toString("base64"));
  await command(socket, `MAIL FROM:<${from}>`);
  await command(socket, `RCPT TO:<${recipient}>`);
  const dataResponse = await command(socket, "DATA");
  if (!dataResponse.startsWith("354")) {
    throw new Error(`SMTP DATA rejected: ${dataResponse}`);
  }
  const message = [
    `From: ${from}`,
    `To: ${recipient}`,
    `Subject: EdgeGuard Security Report`,
    "MIME-Version: 1.0",
    "Content-Type: text/plain; charset=utf-8",
    "",
    body,
    ".",
    "",
  ].join("\r\n");
  socket.write(message);
  const finalResponse = await readResponse(socket);
  if (!finalResponse.startsWith("250")) {
    throw new Error(`SMTP delivery failed: ${finalResponse}`);
  }
  socket.end();
}

async function logicalWipe(context: EdgeGuardContext): Promise<{ readonly payload: string; readonly zeroedFileHashes: readonly string[] }> {
  const urls = context.fetchedResources.map((resource) => resource.url);
  const payload = `${context.targetUrl}\n${urls.join("\n")}\n${context.findings.length}\n${context.secretCandidates.length}`;
  for (const resource of context.fetchedResources) {
    resource.body.fill(0);
  }
  const zeroedFileHashes: string[] = [];
  for (const filePath of context.temporaryFiles) {
    const contents = await readFile(filePath);
    const zeroBuffer = Buffer.alloc(contents.byteLength, 0);
    zeroedFileHashes.push(createHash("sha256").update(zeroBuffer).digest("hex"));
    await writeFile(filePath, zeroBuffer);
    await unlink(filePath);
  }
  context.fetchedResources.length = 0;
  context.findings.length = 0;
  context.secretCandidates.length = 0;
  context.attackPathChains.length = 0;
  context.attackGraph = { nodes: [], edges: [] };
  context.terminalAscii = "";
  context.mermaidDiagram = "";
  context.reportOutput = "";
  context.temporaryFiles.length = 0;
  context.safetyScore = 0;
  Reflect.set(context, "targetUrl", "");
  Reflect.set(context.cliOptions, "handoffEmail", undefined);
  Reflect.set(context.cliOptions, "handoffWebhook", undefined);
  Reflect.set(context.cliOptions, "outPath", undefined);
  return { payload, zeroedFileHashes };
}

async function wipeReceipt(context: EdgeGuardContext): Promise<string> {
  const wipe = await logicalWipe(context);
  const hash = createHash("sha256").update(Buffer.from(wipe.payload)).digest("hex");
  const fileHashes = wipe.zeroedFileHashes.map((fileHash) => `ZEROED_FILE:${fileHash}`).join("|");
  return `SHA256:${hash}${fileHashes === "" ? "" : `|${fileHashes}`}`;
}

export async function run(context: EdgeGuardContext): Promise<void> {
  const deletedUrls = context.fetchedResources.map((resource) => resource.url);
  const exitFailure = context.findings.some((finding) =>
    severityRank[finding.severity] >= severityRank[context.cliOptions.failOn],
  );
  context.safetyScore = safetyScore(context.findings);
  const report = render(context, context.cliOptions.format);
  const defaultTerminal = context.cliOptions.formatExplicit !== true && context.cliOptions.format === "json";
  context.reportOutput = report;
  if (context.cliOptions.handoffWebhook !== undefined) {
    await deliverWebhook(context, report);
  }
  if (context.cliOptions.handoffEmail !== undefined) {
    await deliverEmail(context, report);
  }
  if (!context.cliOptions.mcp && !defaultTerminal) {
    if (context.cliOptions.outPath !== undefined) {
      await writeFile(context.cliOptions.outPath, report);
    } else {
      stdout.write(`${report}\n`);
    }
  }
  const receipt = await wipeReceipt(context);
  const zeroRetentionReceipt: ZeroRetentionReceipt = {
    retained: false,
    receiptId: randomUUID(),
    generatedAt: new Date().toISOString(),
    deletedResourceUrls: deletedUrls,
  };
  context.zeroRetentionReceipt = zeroRetentionReceipt;
  context.wipeReceipt = receipt;
  if (defaultTerminal) {
    const finalReport = report.replace("SHA256:PENDING", receipt);
    if (!context.cliOptions.mcp) {
      if (context.cliOptions.outPath !== undefined) {
        await writeFile(context.cliOptions.outPath, finalReport);
      } else {
        stdout.write(`${finalReport}\n`);
      }
    }
    context.reportOutput = "";
  }
  context.exitFailure = exitFailure;
  if (!context.cliOptions.mcp && !defaultTerminal) {
    stdout.write(`EdgeGuard zero-retention wipe confirmation: ${receipt}\n`);
  } else if (context.cliOptions.mcp) {
    stderr.write(`EdgeGuard zero-retention wipe confirmation: ${receipt}\n`);
  }
}
