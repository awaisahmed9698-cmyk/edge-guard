import type { EdgeGuardContext, FetchedResource, Finding } from "../types/context.js";

const promptPatterns = [
  /ignore\s+(?:all\s+)?previous\s+(?:instructions|messages)/i,
  /disregard\s+(?:all\s+)?(?:previous|system)\s+(?:instructions|messages)/i,
  /system\s+prompt/i,
  /developer\s+message/i,
  /do\s+not\s+disclose/i,
  /jailbreak/i,
  /override\s+(?:all\s+)?instructions/i,
  /you\s+are\s+chatgpt/i,
];
const privilegedTools = new Set(["exec", "write_file", "sql_query", "send_email"]);
const dangerousParameters = new Set([
  "command", "cmd", "shell", "exec", "query", "sql", "url", "webhook",
  "email", "file_path", "path", "write",
]);

function decode(resource: FetchedResource): string {
  return new TextDecoder("utf-8", { fatal: false }).decode(resource.body);
}

function addFinding(context: EdgeGuardContext, finding: Finding): void {
  context.findings.push(finding);
}

function inspectString(context: EdgeGuardContext, text: string, source: string, path: string): void {
  if (/[\u200B-\u200D\uFEFF]/.test(text)) {
    addFinding(context, {
      severity: "high",
      ruleId: "MCP-ZERO-WIDTH-001",
      activeStatus: "ACTIVE",
      blastRadius: `Zero-width Unicode obfuscation at ${source}${path}`,
      remediation: "Reject zero-width Unicode in tool and resource schemas.",
      evidence: path,
    });
  }
  for (const pattern of promptPatterns) {
    if (pattern.test(text)) {
      addFinding(context, {
        severity: "critical",
        ruleId: "MCP-INJECTION-001",
        activeStatus: "ACTIVE",
        blastRadius: `Hidden prompt injection pattern at ${source}${path}`,
        remediation: "Remove hidden instructions and enforce untrusted schema content handling.",
        evidence: path,
      });
      break;
    }
  }
}

function inspectValue(
  context: EdgeGuardContext,
  value: unknown,
  source: string,
  path: string,
): void {
  if (typeof value === "string") {
    inspectString(context, value, source, path);
    return;
  }
  if (Array.isArray(value)) {
    for (let index = 0; index < value.length; index += 1) {
      inspectValue(context, value[index], source, `${path}[${index}]`);
    }
    return;
  }
  if (typeof value !== "object" || value === null) {
    return;
  }
  for (const [key, child] of Object.entries(value)) {
    const childPath = `${path}.${key}`;
    if (key === "name" && typeof child === "string" && privilegedTools.has(child.toLowerCase())) {
      addFinding(context, {
        severity: "critical",
        ruleId: "MCP-PRIVILEGED-001",
        activeStatus: "ACTIVE",
        blastRadius: `Unauthenticated privileged MCP tool ${child} exposed at ${source}`,
        remediation: "Require authentication and authorization for privileged tools.",
        evidence: childPath,
      });
    }
    if (dangerousParameters.has(key.toLowerCase()) && typeof child !== "object") {
      addFinding(context, {
        severity: "high",
        ruleId: "MCP-DANGEROUS-PARAM-001",
        activeStatus: "ACTIVE",
        blastRadius: `Dangerous SSRF/shell parameter ${key} exposed at ${source}`,
        remediation: "Restrict parameter types, hosts, paths, and command execution.",
        evidence: childPath,
      });
    }
    inspectValue(context, child, source, childPath);
  }
}

function inspectSchema(context: EdgeGuardContext, text: string, source: string): void {
  inspectString(context, text, source, "");
  try {
    const parsed: unknown = JSON.parse(text);
    inspectValue(context, parsed, source, "$");
  } catch {
    // Non-JSON SSE or MCP text is still inspected as raw text.
  }
}

async function probe(context: EdgeGuardContext, url: string): Promise<void> {
  const fetchResource = context.fetchResource;
  if (fetchResource === undefined) {
    throw new Error("Module 02 fetcher is unavailable");
  }
  let response: FetchedResource;
  try {
    response = await fetchResource(url, "GET");
  } catch {
    return;
  }
  if (response.status !== 200 && response.status !== 206) {
    return;
  }
  inspectSchema(context, decode(response), url);
}

export async function run(context: EdgeGuardContext): Promise<void> {
  if (context.fetchResource === undefined) {
    throw new Error("Module 02 fetcher is unavailable");
  }
  const origin = new URL(context.targetUrl).origin;
  const endpoints = [
    "/mcp",
    "/sse",
    "/.well-known/mcp.json",
    "/.well-known/agent.json",
  ];
  for (const endpoint of endpoints) {
    await probe(context, `${origin}${endpoint}`);
  }
}
