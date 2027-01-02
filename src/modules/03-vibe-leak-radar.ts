import type {
  EdgeGuardContext,
  Finding,
  FetchedResource,
  SecretCandidate,
} from "../types/context.js";

type KeyKind = SecretCandidate["kind"];
type KeyMatch = { readonly kind: KeyKind; readonly value: string; readonly label: string };
type Verification = "ACTIVE" | "REVOKED" | "UNVERIFIED";

const keyPatterns: readonly { readonly kind: KeyKind; readonly label: string; readonly pattern: RegExp }[] = [
  { kind: "anthropic", label: "Anthropic API key", pattern: /sk-ant-[A-Za-z0-9_-]{20,}/g },
  { kind: "stripe", label: "Stripe live secret key", pattern: /sk_live_[A-Za-z0-9]{20,}/g },
  { kind: "stripe", label: "Stripe live secret key", pattern: /sk-live-[A-Za-z0-9_-]{20,}/g },
  { kind: "google", label: "Google API key", pattern: /AIza[0-9A-Za-z_-]{20,}/g },
  { kind: "aws", label: "AWS access key", pattern: /AKIA[0-9A-Z]{16}/g },
  { kind: "github", label: "GitHub personal access token", pattern: /ghp_[A-Za-z0-9]{36,}/g },
  { kind: "openai", label: "OpenAI API key", pattern: /sk-(?!ant-|live-)[A-Za-z0-9_-]{20,}/g },
];

function decodeJwtPayload(jwt: string): Record<string, unknown> | undefined {
  try {
    const parts = jwt.split(".");
    if (parts.length !== 3) {
      return undefined;
    }
    const payload = Buffer.from(parts[1] ?? "", "base64url").toString("utf8");
    const decoded: unknown = JSON.parse(payload);
    return typeof decoded === "object" && decoded !== null ? decoded as Record<string, unknown> : undefined;
  } catch {
    return undefined;
  }
}

function extractCredentials(text: string): readonly KeyMatch[] {
  const matches: KeyMatch[] = [];
  for (const entry of keyPatterns) {
    entry.pattern.lastIndex = 0;
    let match: RegExpExecArray | null;
    while ((match = entry.pattern.exec(text)) !== null) {
      const raw = match[0];
      const rawBuffer = Buffer.from(raw);
      rawBuffer.fill(0);
      matches.push({ kind: entry.kind, value: raw, label: entry.label });
    }
  }
  const jwtPattern = /eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/g;
  let jwtMatch: RegExpExecArray | null;
  while ((jwtMatch = jwtPattern.exec(text)) !== null) {
    const jwt = jwtMatch[0];
    const decoded = decodeJwtPayload(jwt);
    const role = decoded?.["role"];
    if (role === "anon" || role === "service_role") {
      const rawBuffer = Buffer.from(jwt);
      rawBuffer.fill(0);
      matches.push({
        kind: "supabase",
        value: jwt,
        label: `Supabase ${role} JWT`,
      });
    }
  }
  return matches;
}

function redact(value: string): string {
  return `${value.slice(0, 8)}****`;
}

function statusFromResponse(status: number): Verification {
  if (status >= 200 && status < 300) {
    return "ACTIVE";
  }
  if (status === 401 || status === 403) {
    return "REVOKED";
  }
  return "UNVERIFIED";
}

async function verify(
  context: EdgeGuardContext,
  match: KeyMatch,
  sourceUrl: string,
): Promise<Verification> {
  const fetchResource = context.fetchResource;
  if (fetchResource === undefined) {
    return "UNVERIFIED";
  }
  try {
    if (match.kind === "aws") {
      return "UNVERIFIED";
    }
    if (match.kind === "github" || match.kind === "supabase_url") {
      return "UNVERIFIED";
    }
    if (match.kind === "openai") {
      const response = await fetchResource("https://api.openai.com/v1/models", "GET", {
        Authorization: `Bearer ${match.value}`,
      });
      return statusFromResponse(response.status);
    }
    if (match.kind === "anthropic") {
      const response = await fetchResource("https://api.anthropic.com/v1/models", "GET", {
        "x-api-key": match.value,
        "anthropic-version": "2023-06-01",
      });
      return statusFromResponse(response.status);
    }
    if (match.kind === "google") {
      const response = await fetchResource(
        `https://generativelanguage.googleapis.com/v1beta/models?key=${encodeURIComponent(match.value)}`,
      );
      return statusFromResponse(response.status);
    }
    if (match.kind === "stripe") {
      const response = await fetchResource("https://api.stripe.com/v1/balance", "GET", {
        Authorization: `Bearer ${match.value}`,
      });
      return statusFromResponse(response.status);
    }
    const projectMatch = sourceUrl.match(/https:\/\/[^/"']+\.supabase\.co/i);
    const projectUrl = projectMatch?.[0] ?? new URL(sourceUrl).origin;
    const response = await fetchResource(`${projectUrl}/auth/v1/settings`, "GET", {
      apikey: match.value,
    });
    return statusFromResponse(response.status);
  } catch {
    return "UNVERIFIED";
  }
}

function addFinding(context: EdgeGuardContext, finding: Finding): void {
  context.findings.push(finding);
}

async function scanText(
  context: EdgeGuardContext,
  text: string,
  sourceUrl: string,
): Promise<void> {
  const supabaseUrlPattern = /https:\/\/[A-Za-z0-9-]+\.supabase\.co\b/gi;
  let supabaseUrlMatch: RegExpExecArray | null;
  while ((supabaseUrlMatch = supabaseUrlPattern.exec(text)) !== null) {
    const value = supabaseUrlMatch[0];
    addFinding(context, {
      severity: "high",
      ruleId: "VIBE-LEAK-001",
      activeStatus: "UNVERIFIED",
      blastRadius: "Supabase project URL exposed in passive source content",
      remediation: "Remove the Supabase project URL from client-visible source where unnecessary and restrict project access.",
      evidence: value,
    });
    context.secretCandidates.push({
      kind: "supabase_url",
      redactedValue: value,
      sourceUrl,
      activeStatus: "UNVERIFIED",
    });
  }
  const credentials = extractCredentials(text);
  for (const match of credentials) {
    const activeStatus = await verify(context, match, sourceUrl);
    const redactedValue = redact(match.value);
    const severity = match.kind === "aws" || match.kind === "stripe" || match.kind === "supabase"
      ? "critical"
      : match.kind === "anthropic" || match.kind === "google"
        ? "high"
        : "high";
    const finding: Finding = {
      severity,
      ruleId: "VIBE-LEAK-001",
      activeStatus,
      blastRadius: `${match.label} exposed in passive source content`,
      remediation: "Revoke the credential, rotate it, and remove it from client-visible source.",
      evidence: redactedValue,
    };
    addFinding(context, finding);
    context.secretCandidates.push({
      kind: match.kind,
      redactedValue,
      sourceUrl,
      activeStatus,
    });
  }

  const envPattern = /\b(?:NEXT_PUBLIC_|VITE_)[A-Z0-9_]+\b/g;
  let envMatch: RegExpExecArray | null;
  while ((envMatch = envPattern.exec(text)) !== null) {
    addFinding(context, {
      severity: "medium",
      ruleId: "VIBE-ENV-001",
      activeStatus: "UNVERIFIED",
      blastRadius: `Client-visible environment variable ${envMatch[0]}`,
      remediation: "Move secrets to server-only environment variables and rotate exposed values.",
    });
  }

  const urlPattern = /https?:\/\/[A-Za-z0-9.-]+(?:\/[^\s"'`<>]*)?/g;
  let urlMatch: RegExpExecArray | null;
  while ((urlMatch = urlPattern.exec(text)) !== null) {
    const url = urlMatch[0];
    if (/staging|stage|dev|backend|api|admin/i.test(url)) {
      addFinding(context, {
        severity: "medium",
        ruleId: "VIBE-SHADOW-001",
        activeStatus: "UNVERIFIED",
        blastRadius: `Shadow backend or staging URL: ${url}`,
        remediation: "Remove client-visible internal URLs and restrict backend endpoints.",
      });
    }
  }
}

function decodeBody(resource: FetchedResource): string {
  return new TextDecoder("utf-8", { fatal: false }).decode(resource.body);
}

async function scanResource(
  context: EdgeGuardContext,
  resource: FetchedResource,
  discovered: Set<string>,
): Promise<void> {
  if (discovered.has(resource.url)) {
    return;
  }
  discovered.add(resource.url);
  const text = decodeBody(resource);
  if (/\.map(?:\?[^/]*)?$/.test(resource.url)) {
    addFinding(context, {
      severity: "high",
      ruleId: "VIBE-SOURCEMAP-001",
      activeStatus: "ACTIVE",
      blastRadius: "Public JavaScript source map exposed",
      remediation: "Disable production source maps and restrict source-map access.",
      evidence: resource.url,
    });
  }
  await scanText(context, text, resource.url);

  if (/\.js(?:\?[^/]*)?$|\.mjs(?:\?[^/]*)?$/.test(resource.url)) {
    const mapMatch = text.match(/\/\/[#@]\s*sourceMappingURL=([^\s]+)/);
    if (mapMatch?.[1] !== undefined) {
      const mapUrl = new URL(mapMatch[1], resource.url).href;
      const fetchResource = context.fetchResource;
      if (fetchResource !== undefined) {
        const mapResource = await fetchResource(mapUrl);
        await scanResource(context, mapResource, discovered);
      }
    }
  }

  if (/\.map(?:\?[^/]*)?$/.test(resource.url)) {
    try {
      const parsed: unknown = JSON.parse(text);
      if (typeof parsed === "object" && parsed !== null && "sourcesContent" in parsed) {
        const contents = (parsed as { readonly sourcesContent?: unknown }).sourcesContent;
        if (Array.isArray(contents)) {
          for (const content of contents) {
            if (typeof content === "string") {
              await scanText(context, content, resource.url);
            }
          }
        }
      }
    } catch {
      // Source maps that fail JSON parsing are ignored.
    }
  }

  const scriptPattern = /(?:src|href)=["']([^"']+\.(?:js|mjs)(?:\?[^"']*)?)["']/gi;
  let scriptMatch: RegExpExecArray | null;
  while ((scriptMatch = scriptPattern.exec(text)) !== null) {
    const scriptUrl = new URL(scriptMatch[1] ?? "", resource.url).href;
    const fetchResource = context.fetchResource;
    if (fetchResource !== undefined) {
      const scriptResource = await fetchResource(scriptUrl);
      await scanResource(context, scriptResource, discovered);
    }
  }
  resource.body.fill(0);
}

export async function run(context: EdgeGuardContext): Promise<void> {
  if (context.fetchResource === undefined) {
    throw new Error("Module 02 fetcher is unavailable");
  }
  const discovered = new Set<string>();
  const resources = [...context.fetchedResources];
  for (const resource of resources) {
    await scanResource(context, resource, discovered);
  }
  for (const resource of context.fetchedResources) {
    if (!discovered.has(resource.url)) {
      await scanResource(context, resource, discovered);
    }
  }
}
