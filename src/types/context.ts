export type Severity = "low" | "medium" | "high" | "critical";
export type OutputFormat = "json" | "sarif" | "markdown";

export interface CliOptions {
  readonly demo: boolean;
  readonly format: OutputFormat;
  readonly formatExplicit?: boolean;
  readonly outPath?: string;
  readonly failOn: Severity;
  readonly handoffEmail?: string;
  readonly handoffWebhook?: string;
  readonly autoDelete: boolean;
  readonly mcp: boolean;
}

export interface FetchedResource {
  readonly url: string;
  readonly status: number;
  readonly headers: Readonly<Record<string, string>>;
  readonly body: Uint8Array;
  readonly fetchedAt: string;
}

export interface Finding {
  readonly severity: Severity;
  readonly ruleId: string;
  readonly activeStatus: "ACTIVE" | "REVOKED" | "UNVERIFIED";
  readonly blastRadius: string;
  readonly remediation: string;
  readonly evidence?: string;
  readonly remediationCode?: string;
  readonly blastRadiusEstimate?: BlastRadiusEstimate;
}

export interface BlastRadiusEstimate {
  readonly financialRisk: "low" | "medium" | "high" | "critical";
  readonly dataExposureScope: string;
  readonly complianceImpact: string;
}

export interface SecretCandidate {
  readonly kind: "openai" | "anthropic" | "google" | "stripe" | "aws" | "supabase" | "github" | "supabase_url";
  readonly redactedValue: string;
  readonly sourceUrl: string;
  readonly activeStatus: "ACTIVE" | "REVOKED" | "UNVERIFIED";
}

export interface AttackGraphNode {
  readonly id: string;
  readonly kind: string;
  readonly label: string;
  readonly metadata: Readonly<Record<string, string>>;
}

export interface AttackGraphEdge {
  readonly from: string;
  readonly to: string;
  readonly relation: string;
}

export interface AttackGraph {
  readonly nodes: readonly AttackGraphNode[];
  readonly edges: readonly AttackGraphEdge[];
}

export interface AttackPathChain {
  readonly id: string;
  readonly nodes: readonly string[];
  readonly edges: readonly AttackGraphEdge[];
  readonly blastRadiusEstimate: BlastRadiusEstimate;
}

export interface ZeroRetentionReceipt {
  readonly retained: false;
  readonly receiptId: string;
  readonly generatedAt: string;
  readonly deletedResourceUrls: readonly string[];
}

export interface EdgeGuardContext {
  targetUrl: string;
  cliOptions: CliOptions;
  fetchedResources: FetchedResource[];
  temporaryFiles: string[];
  findings: Finding[];
  secretCandidates: SecretCandidate[];
  attackPathChains: AttackPathChain[];
  terminalAscii?: string;
  mermaidDiagram?: string;
  reportOutput?: string;
  wipeReceipt?: string;
  exitFailure?: boolean;
  fetchResource?: (
    url: string,
    method?: "GET" | "HEAD" | "OPTIONS" | "POST",
    headers?: Readonly<Record<string, string>>,
    body?: Uint8Array,
  ) => Promise<FetchedResource>;
  resolvePinnedAddress?: (hostname: string) => Promise<string>;
  attackGraph: AttackGraph;
  safetyScore: number;
  zeroRetentionReceipt: ZeroRetentionReceipt;
}
