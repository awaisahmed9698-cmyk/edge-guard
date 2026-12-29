import type {
  EdgeGuardContext,
  FetchedResource,
  Finding,
  SecretCandidate,
} from "../types/context.js";

type KeyKind = SecretCandidate["kind"];

function decode(resource: FetchedResource): string {
  return new TextDecoder("utf-8", { fatal: false }).decode(resource.body);
}

function addFinding(context: EdgeGuardContext, finding: Finding): void {
  context.findings.push(finding);
}

function keyEvidence(context: EdgeGuardContext, kind: KeyKind): string | undefined {
  const candidate = context.secretCandidates.find((entry) => entry.kind === kind);
  return candidate === undefined ? undefined : `${kind}:${candidate.redactedValue}`;
}

function allKeyEvidence(context: EdgeGuardContext): string | undefined {
  const evidence = context.secretCandidates.map((entry) => `${entry.kind}:${entry.redactedValue}`);
  return evidence.length === 0 ? undefined : evidence.join(",");
}

async function probe(
  context: EdgeGuardContext,
  url: string,
  method: "HEAD" | "GET" | "OPTIONS",
): Promise<FetchedResource | undefined> {
  const fetchResource = context.fetchResource;
  if (fetchResource === undefined) {
    throw new Error("Module 02 fetcher is unavailable");
  }
  try {
    return await fetchResource(url, method);
  } catch {
    return undefined;
  }
}

async function probeSupabase(context: EdgeGuardContext, origin: string): Promise<void> {
  const root = await probe(context, `${origin}/rest/v1/`, "GET");
  if (root !== undefined && (root.status === 200 || root.status === 206)) {
    addFinding(context, {
      severity: "high",
      ruleId: "BAAS-SUPABASE-001",
      activeStatus: "ACTIVE",
      blastRadius: "Unauthenticated Supabase REST schema or root exposed",
      remediation: "Enable RLS, revoke anonymous grants, and restrict REST access.",
      evidence: keyEvidence(context, "supabase"),
    });
  }
  const tables = ["profiles", "users", "todos", "posts", "items", "messages", "products", "orders", "bookings", "documents"];
  for (const table of tables) {
    const response = await probe(context, `${origin}/rest/v1/${table}?select=*&limit=1`, "GET");
    if (response !== undefined && (response.status === 200 || response.status === 206)) {
      addFinding(context, {
        severity: "critical",
        ruleId: "BAAS-SUPABASE-002",
        activeStatus: "ACTIVE",
        blastRadius: `Unauthenticated Supabase REST table ${table} returned rows`,
        remediation: "Enable RLS and enforce authenticated policies for this table.",
        evidence: keyEvidence(context, "supabase"),
      });
    }
  }
}

async function probeFirebase(context: EdgeGuardContext, origin: string): Promise<void> {
  const endpoints = ["/.json", "/users.json", "/profiles.json", "/posts.json", "/config.json", "/data.json", "/settings.json"];
  for (const endpoint of endpoints) {
    const response = await probe(context, `${origin}${endpoint}`, "GET");
    if (response !== undefined && response.status === 200) {
      const text = decode(response);
      if (text.trimStart().startsWith("{") || text.trimStart().startsWith("[")) {
        addFinding(context, {
          severity: "critical",
          ruleId: "BAAS-FIREBASE-001",
          activeStatus: "ACTIVE",
          blastRadius: `Public Firebase JSON endpoint ${endpoint} returned data`,
          remediation: "Set Firebase Realtime Database rules to deny unauthenticated reads.",
          evidence: keyEvidence(context, "google"),
        });
      }
    }
  }
}

async function probeGraphql(context: EdgeGuardContext, origin: string): Promise<void> {
  const query = encodeURIComponent("{__schema{queryType{name}mutationType{name}}}");
  const endpoints = ["/graphql", "/api/graphql", "/v1/graphql"];
  for (const endpoint of endpoints) {
    const response = await probe(context, `${origin}${endpoint}?query=${query}`, "GET");
    if (response !== undefined && response.status === 200) {
      const text = decode(response);
      if (text.includes("__schema") || text.includes("queryType")) {
        addFinding(context, {
          severity: "high",
          ruleId: "BAAS-GRAPHQL-001",
          activeStatus: "ACTIVE",
          blastRadius: `GraphQL introspection exposed at ${endpoint}`,
          remediation: "Disable introspection in production and require authentication.",
          evidence: allKeyEvidence(context),
        });
      }
    }
  }
}

async function probeBuckets(context: EdgeGuardContext, target: URL): Promise<void> {
  const bucket = target.hostname.split(".")[0]?.toLowerCase();
  if (bucket === undefined || bucket === "") {
    return;
  }
  const s3 = await probe(context, `https://${bucket}.s3.amazonaws.com/?list-type=2&max-keys=1`, "GET");
  if (s3 !== undefined && s3.status === 200) {
    const text = decode(s3);
    if (text.includes("<ListBucketResult")) {
      addFinding(context, {
        severity: "critical",
        ruleId: "BAAS-S3-001",
        activeStatus: "ACTIVE",
        blastRadius: `Public S3 bucket listing exposed for ${bucket}`,
        remediation: "Disable public access and require authenticated bucket policies.",
        evidence: keyEvidence(context, "aws"),
      });
    }
  }
  const gcs = await probe(context, `https://storage.googleapis.com/${bucket}/?max-keys=1`, "GET");
  if (gcs !== undefined && gcs.status === 200) {
    const text = decode(gcs);
    if (text.includes("<ListBucketResult")) {
      addFinding(context, {
        severity: "critical",
        ruleId: "BAAS-GCS-001",
        activeStatus: "ACTIVE",
        blastRadius: `Public GCS bucket listing exposed for ${bucket}`,
        remediation: "Disable public access and require authenticated IAM policies.",
        evidence: keyEvidence(context, "google"),
      });
    }
  }
}

export async function run(context: EdgeGuardContext): Promise<void> {
  if (context.fetchResource === undefined) {
    throw new Error("Module 02 fetcher is unavailable");
  }
  const target = new URL(context.targetUrl);
  const origin = target.origin;
  await probeSupabase(context, origin);
  await probeFirebase(context, origin);
  await probeGraphql(context, origin);
  await probeBuckets(context, target);
}
