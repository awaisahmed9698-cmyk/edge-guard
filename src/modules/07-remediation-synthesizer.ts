import type {
  AttackGraphEdge,
  AttackGraphNode,
  AttackPathChain,
  BlastRadiusEstimate,
  EdgeGuardContext,
  Finding,
  Severity,
} from "../types/context.js";

const severityRisk: Readonly<Record<Severity, BlastRadiusEstimate["financialRisk"]>> = {
  low: "low",
  medium: "medium",
  high: "high",
  critical: "critical",
};

function estimate(finding: Finding): BlastRadiusEstimate {
  const financialRisk = severityRisk[finding.severity];
  const dataExposureScope = finding.severity === "critical"
    ? "Customer data, credentials, and privileged backend capabilities"
    : finding.severity === "high"
      ? "Sensitive application data and service capabilities"
      : "Limited application metadata or configuration";
  const complianceImpact = finding.severity === "critical"
    ? "Potential PCI DSS, SOC 2, HIPAA, GDPR, and ISO 27001 control failure"
    : finding.severity === "high"
      ? "Potential SOC 2, GDPR, and ISO 27001 control failure"
      : "Review-required security control or configuration gap";
  return { financialRisk, dataExposureScope, complianceImpact };
}

function remediationCode(finding: Finding): string {
  const rule = finding.ruleId;
  if (rule.startsWith("BAAS-SUPABASE")) {
    return `-- Supabase RLS policy\nALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;\nCREATE POLICY "authenticated_read_own" ON public.profiles\nFOR SELECT TO authenticated USING (auth.uid() = user_id);\nREVOKE ALL ON public.profiles FROM anon;\nGRANT SELECT ON public.profiles TO authenticated;`;
  }
  if (rule.startsWith("TLS-HEADER")) {
    return `# Nginx\nadd_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;\nadd_header Content-Security-Policy "default-src 'self'; object-src 'none'; base-uri 'none'" always;\n\n# Cloudflare/Vercel\n{ "Strict-Transport-Security": "max-age=31536000; includeSubDomains", "Content-Security-Policy": "default-src 'self'; object-src 'none'; base-uri 'none'" }`;
  }
  if (rule.startsWith("TLS-CORS")) {
    return `# Nginx\nadd_header Access-Control-Allow-Origin "https://app.example.com" always;\n\n# Vercel\n{ "Access-Control-Allow-Origin": "https://app.example.com" }`;
  }
  if (rule.startsWith("MCP")) {
    return `// MCP OAuth/auth middleware\nexport function requireOAuth(req, res, next) {\n  const token = req.headers.authorization?.replace(/^Bearer /, "");\n  if (!token || !verifyJwt(token)) return res.status(401).json({ error: "unauthorized" });\n  if (!hasRequiredScope(token, "mcp.tools.execute")) return res.status(403).json({ error: "forbidden" });\n  next();\n}`;
  }
  if (rule.startsWith("VIBE-LEAK") || rule.startsWith("VIBE-ENV")) {
    return `# Disable source maps and client-visible secrets\nGENERATE_SOURCEMAP=false\nNEXT_PUBLIC_* = client-safe values only\nVITE_* = client-safe values only\n# Revoke and rotate exposed credentials.`;
  }
  if (rule.startsWith("TLS-FILE")) {
    return `# Nginx deny dotfiles\nlocation ~ (^|/)\\.(env|git)(/|$) { deny all; return 404; }\n\n# Cloudflare/Vercel: block /.env and /.git/* at edge before origin.`;
  }
  return `# Generic remediation\n# 1. Revoke or rotate exposed credentials.\n# 2. Require authentication and least-privilege authorization.\n# 3. Restrict network, host, path, and command parameters.\n# 4. Add regression tests and verify the finding is closed.`;
}

function chainFor(finding: Finding, index: number): AttackPathChain {
  const estimateValue = finding.blastRadiusEstimate ?? estimate(finding);
  const nodes = [
    `Public Source/Endpoint ${index + 1}`,
    `Finding ${finding.ruleId}`,
    `Exposed Capability ${finding.ruleId}`,
    `Blast Radius ${finding.blastRadius}`,
  ];
  return {
    id: `chain-${index + 1}`,
    nodes,
    edges: [
      { from: nodes[0] ?? "", to: nodes[1] ?? "", relation: "discovery" },
      { from: nodes[1] ?? "", to: nodes[2] ?? "", relation: "exploitation" },
      { from: nodes[2] ?? "", to: nodes[3] ?? "", relation: "impact" },
    ],
    blastRadiusEstimate: estimateValue,
  };
}

function asciiTree(chains: readonly AttackPathChain[]): string {
  const lines = ["EdgeGuard Attack-Path Graph"];
  for (const chain of chains) {
    lines.push(`├─ ${chain.id}`);
    for (let index = 0; index < chain.nodes.length; index += 1) {
      const prefix = index === chain.nodes.length - 1 ? "│  └─" : "│  ├─";
      lines.push(`${prefix} ${chain.nodes[index] ?? ""}`);
    }
  }
  return lines.join("\n");
}

function mermaid(chains: readonly AttackPathChain[]): string {
  const lines = ["flowchart LR"];
  let nodeIndex = 0;
  for (const chain of chains) {
    const ids: string[] = [];
    for (const node of chain.nodes) {
      const id = `N${nodeIndex}`;
      nodeIndex += 1;
      ids.push(id);
      lines.push(`  ${id}["${node.replace(/"/g, "'")}"]`);
    }
    for (let index = 0; index < ids.length - 1; index += 1) {
      lines.push(`  ${ids[index]} --> ${ids[index + 1]}`);
    }
  }
  return lines.join("\n");
}

export async function run(context: EdgeGuardContext): Promise<void> {
  const findings: Finding[] = [];
  const chains: AttackPathChain[] = [];
  const graphNodes: AttackGraphNode[] = [];
  const graphEdges: AttackGraphEdge[] = [];
  for (let index = 0; index < context.findings.length; index += 1) {
    const finding = context.findings[index];
    if (finding === undefined) {
      continue;
    }
    const estimateValue = estimate(finding);
    const replacement: Finding = {
      ...finding,
      remediationCode: remediationCode(finding),
      blastRadiusEstimate: estimateValue,
    };
    findings.push(replacement);
    const chain = chainFor(replacement, index);
    chains.push(chain);
    for (let nodeIndex = 0; nodeIndex < chain.nodes.length; nodeIndex += 1) {
      const chainNodeId = `chain-${index + 1}-node-${nodeIndex + 1}`;
      graphNodes.push({
        id: chainNodeId,
        kind: "attack-path",
        label: chain.nodes[nodeIndex] ?? "",
        metadata: {
          chainId: chain.id,
          financialRisk: estimateValue.financialRisk,
        },
      });
      if (nodeIndex > 0) {
        graphEdges.push({
          from: `chain-${index + 1}-node-${nodeIndex}`,
          to: chainNodeId,
          relation: chain.edges[nodeIndex - 1]?.relation ?? "chain",
        });
      }
    }
    const nodeId = `finding-${index + 1}`;
    graphNodes.push({
      id: nodeId,
      kind: "finding",
      label: finding.ruleId,
      metadata: {
        severity: finding.severity,
        status: finding.activeStatus,
        financialRisk: estimateValue.financialRisk,
      },
    });
    graphEdges.push({ from: nodeId, to: `blast-${index + 1}`, relation: "impact" });
    graphNodes.push({
      id: `blast-${index + 1}`,
      kind: "blast-radius",
      label: finding.blastRadius,
      metadata: {
        dataExposureScope: estimateValue.dataExposureScope,
        complianceImpact: estimateValue.complianceImpact,
      },
    });
  }
  context.findings = findings;
  context.attackPathChains = chains;
  context.attackGraph = { nodes: graphNodes, edges: graphEdges };
  context.terminalAscii = asciiTree(chains);
  context.mermaidDiagram = mermaid(chains);
}
