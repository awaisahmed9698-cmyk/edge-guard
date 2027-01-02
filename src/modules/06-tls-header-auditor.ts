import { connect } from "node:tls";
import type { TLSSocket } from "node:tls";
import type { EdgeGuardContext, FetchedResource, Finding } from "../types/context.js";

function decode(resource: FetchedResource): string {
  return new TextDecoder("utf-8", { fatal: false }).decode(resource.body);
}

function addFinding(context: EdgeGuardContext, finding: Finding): void {
  context.findings.push(finding);
}

async function probe(context: EdgeGuardContext, url: string): Promise<FetchedResource | undefined> {
  const fetchResource = context.fetchResource;
  if (fetchResource === undefined) {
    throw new Error("Module 02 fetcher is unavailable");
  }
  try {
    return await fetchResource(url, "GET");
  } catch {
    return undefined;
  }
}

function certificateExpiration(
  hostname: string,
  resolvePinnedAddress: ((hostname: string) => Promise<string>) | undefined,
): Promise<string | undefined> {
  return new Promise((resolve, reject) => {
    if (resolvePinnedAddress === undefined) {
      reject(new Error("Pinned DNS resolver is unavailable"));
      return;
    }
    resolvePinnedAddress(hostname).then((pinnedAddress) => {
      const socket: TLSSocket = connect({
        host: pinnedAddress,
        port: 443,
        servername: hostname,
        rejectUnauthorized: false,
      });
      socket.setTimeout(5_000, () => socket.destroy(new Error("TLS timeout")));
      socket.once("error", (error) => reject(error));
      socket.once("secureConnect", () => {
        const certificate = socket.getPeerCertificate();
        socket.destroy();
        resolve(certificate.valid_to);
      });
    }).catch(reject);
  });
}

async function auditExposedFiles(context: EdgeGuardContext, origin: string): Promise<void> {
  const env = await probe(context, `${origin}/.env`);
  if (env !== undefined && env.status === 200 && decode(env).trim() !== "") {
    addFinding(context, {
      severity: "critical",
      ruleId: "TLS-FILE-001",
      activeStatus: "ACTIVE",
      blastRadius: "Public /.env file exposed",
      remediation: "Block dotfiles at the web server and rotate every exposed secret.",
      evidence: "/.env",
    });
  }
  const gitConfig = await probe(context, `${origin}/.git/config`);
  if (gitConfig !== undefined && gitConfig.status === 200) {
    const text = decode(gitConfig);
    if (text.includes("[core]") || text.includes("repositoryformatversion")) {
      addFinding(context, {
        severity: "critical",
        ruleId: "TLS-FILE-002",
        activeStatus: "ACTIVE",
        blastRadius: "Public /.git/config exposed",
        remediation: "Block .git directories and remove repository metadata from the web root.",
        evidence: "/.git/config",
      });
    }
  }
}

async function auditHeaders(context: EdgeGuardContext, target: URL): Promise<void> {
  const fetchResource = context.fetchResource;
  if (fetchResource === undefined) {
    throw new Error("Module 02 fetcher is unavailable");
  }
  let resource = context.fetchedResources.find((entry) => entry.url === target.href);
  if (resource === undefined) {
    resource = await fetchResource(target.href, "HEAD");
  }
  const headers = resource.headers;
  const hsts = headers["strict-transport-security"];
  const csp = headers["content-security-policy"];
  const cors = headers["access-control-allow-origin"];

  if (target.protocol === "https:" && (hsts === undefined || hsts.trim() === "")) {
    addFinding(context, {
      severity: "medium",
      ruleId: "TLS-HEADER-001",
      activeStatus: "ACTIVE",
      blastRadius: "Missing HSTS header",
      remediation: "Set Strict-Transport-Security with an appropriate max-age.",
    });
  }
  if (csp === undefined || csp.trim() === "") {
    addFinding(context, {
      severity: "medium",
      ruleId: "TLS-HEADER-002",
      activeStatus: "ACTIVE",
      blastRadius: "Missing Content-Security-Policy header",
      remediation: "Deploy a restrictive CSP and remove unsafe-inline/unsafe-eval.",
    });
  }
  if (cors?.trim() === "*") {
    addFinding(context, {
      severity: "high",
      ruleId: "TLS-CORS-001",
      activeStatus: "ACTIVE",
      blastRadius: "Wildcard CORS allows any origin",
      remediation: "Replace wildcard CORS with an explicit allowlist.",
      evidence: "Access-Control-Allow-Origin: *",
    });
  }
}

async function auditCertificate(context: EdgeGuardContext, target: URL): Promise<void> {
  if (target.protocol !== "https:") {
    return;
  }
  try {
    const validTo = await certificateExpiration(target.hostname, context.resolvePinnedAddress);
    if (validTo === undefined) {
      addFinding(context, {
        severity: "medium",
        ruleId: "TLS-CERT-001",
        activeStatus: "UNVERIFIED",
        blastRadius: "TLS certificate expiration could not be read",
        remediation: "Inspect the certificate chain and expiration.",
      });
      return;
    }
    const expiration = new Date(validTo).getTime();
    if (!Number.isFinite(expiration)) {
      addFinding(context, {
        severity: "medium",
        ruleId: "TLS-CERT-001",
        activeStatus: "UNVERIFIED",
        blastRadius: "TLS certificate expiration was invalid",
        remediation: "Inspect the certificate chain and expiration.",
      });
      return;
    }
    const days = (expiration - Date.now()) / 86_400_000;
    if (days <= 0) {
      addFinding(context, {
        severity: "critical",
        ruleId: "TLS-CERT-001",
        activeStatus: "ACTIVE",
        blastRadius: "TLS certificate has expired",
        remediation: "Renew and deploy the certificate immediately.",
        evidence: validTo,
      });
    } else if (days <= 30) {
      addFinding(context, {
        severity: "high",
        ruleId: "TLS-CERT-001",
        activeStatus: "ACTIVE",
        blastRadius: `TLS certificate expires in ${Math.ceil(days)} days`,
        remediation: "Renew and deploy the certificate before expiration.",
        evidence: validTo,
      });
    }
  } catch {
    addFinding(context, {
      severity: "medium",
      ruleId: "TLS-CERT-001",
      activeStatus: "UNVERIFIED",
      blastRadius: "TLS certificate expiration could not be verified",
      remediation: "Inspect the certificate chain and expiration.",
    });
  }
}

export async function run(context: EdgeGuardContext): Promise<void> {
  if (context.fetchResource === undefined) {
    throw new Error("Module 02 fetcher is unavailable");
  }
  const target = new URL(context.targetUrl);
  const origin = target.origin;
  await auditExposedFiles(context, origin);
  await auditHeaders(context, target);
  await auditCertificate(context, target);
}
