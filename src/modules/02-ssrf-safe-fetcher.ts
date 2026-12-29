import { lookup } from "node:dns";
import { request as httpRequest } from "node:http";
import { request as httpsRequest } from "node:https";
import type { IncomingHttpHeaders, IncomingMessage } from "node:http";
import type { EdgeGuardContext, FetchedResource } from "../types/context.js";

const MAX_BODY_BYTES = 2 * 1024 * 1024;
const TIMEOUT_MS = 5_000;
const MAX_CONCURRENT = 5;
const USER_AGENT = "EdgeGuard-Security-Audit/1.0";

interface DispatcherOptions {
  readonly method: string;
  readonly origin: URL | string;
  readonly path: string;
  readonly headers: readonly string[];
  readonly body?: unknown;
}

interface DispatcherHandler {
  onConnect(abort: (error?: Error) => void, context: object): void;
  onHeaders(statusCode: number, headers: readonly Buffer[], resume: () => void, statusText: string): void;
  onData(chunk: Buffer): void;
  onComplete(trailers: readonly Buffer[]): void;
  onError(error: Error): void;
}

interface Dispatcher {
  dispatch(options: DispatcherOptions, handler: DispatcherHandler): void;
  destroy(): void;
  close(): void;
}

interface FetchInitWithDispatcher extends RequestInit {
  readonly dispatcher: Dispatcher;
}

interface LookupResult {
  readonly address: string;
  readonly family: 4 | 6;
}

let activeRequests = 0;
const waiters: Array<() => void> = [];

function acquireSlot(): Promise<void> {
  if (activeRequests < MAX_CONCURRENT) {
    activeRequests += 1;
    return Promise.resolve();
  }
  return new Promise((resolve) => {
    waiters.push(() => {
      activeRequests += 1;
      resolve();
    });
  });
}

function releaseSlot(): void {
  activeRequests -= 1;
  const next = waiters.shift();
  if (next !== undefined) {
    next();
  }
}

function isIpv4Address(address: string): boolean {
  const parts = address.split(".").map(Number);
  return parts.length === 4 && parts.every((part) => Number.isInteger(part) && part >= 0 && part <= 255);
}

function ipv4ToInt(address: string): number {
  const parts = address.split(".").map(Number);
  return ((parts[0] ?? 0) << 24) | ((parts[1] ?? 0) << 16) | ((parts[2] ?? 0) << 8) | (parts[3] ?? 0);
}

function isInRange(address: string, start: string, end: string): boolean {
  const value = ipv4ToInt(address) >>> 0;
  return value >= (ipv4ToInt(start) >>> 0) && value <= (ipv4ToInt(end) >>> 0);
}

function isBlockedIpv4(address: string): boolean {
  return isInRange(address, "127.0.0.0", "127.255.255.255")
    || isInRange(address, "10.0.0.0", "10.255.255.255")
    || isInRange(address, "172.16.0.0", "172.31.255.255")
    || isInRange(address, "192.168.0.0", "192.168.255.255")
    || address === "169.254.169.254";
}

function isBlockedIpv6(address: string): boolean {
  const normalized = address.toLowerCase();
  if (normalized.startsWith("::ffff:")) {
    const suffix = normalized.slice(7);
    if (isIpv4Address(suffix)) {
      return isBlockedIpv4(suffix);
    }
    const parts = suffix.split(":");
    if (parts.length === 2) {
      const high = Number.parseInt(parts[0] ?? "", 16);
      const low = Number.parseInt(parts[1] ?? "", 16);
      if (Number.isInteger(high) && Number.isInteger(low)) {
        const mapped = `${(high >> 8) & 255}.${high & 255}.${(low >> 8) & 255}.${low & 255}`;
        return isBlockedIpv4(mapped);
      }
    }
  }
  return normalized === "::1"
    || normalized.startsWith("fc")
    || normalized.startsWith("fd")
    || normalized.startsWith("fe8")
    || normalized.startsWith("fe9")
    || normalized.startsWith("fea")
    || normalized.startsWith("feb");
}

export function assertSafeAddress(address: string): void {
  if (isIpv4Address(address) && isBlockedIpv4(address)) {
    throw new Error(`Blocked private or loopback IPv4 address: ${address}`);
  }
  if (!isIpv4Address(address) && isBlockedIpv6(address)) {
    throw new Error(`Blocked private or loopback IPv6 address: ${address}`);
  }
}

function lookupAll(hostname: string): Promise<readonly LookupResult[]> {
  return new Promise((resolve, reject) => {
    lookup(hostname, { all: true, verbatim: true }, (error, addresses) => {
      if (error !== null) {
        reject(error);
        return;
      }
      resolve(addresses.map((entry) => ({ address: entry.address, family: entry.family === 6 ? 6 : 4 })));
    });
  });
}

function createPinnedDispatcher(pinned: LookupResult): Dispatcher {
  return {
    dispatch(options: DispatcherOptions, handler: DispatcherHandler): void {
      const origin = options.origin instanceof URL ? options.origin : new URL(options.origin);
      const request = origin.protocol === "https:"
        ? httpsRequest({
            protocol: origin.protocol,
            hostname: origin.hostname,
            port: origin.port || undefined,
            method: options.method,
            path: options.path,
            servername: origin.hostname,
            lookup: (_hostname, options, callback) => {
              if (options.all === true) {
                const allCallback = callback as (
                  error: NodeJS.ErrnoException | null,
                  addresses: readonly LookupResult[],
                ) => void;
                allCallback(null, [{ address: pinned.address, family: pinned.family }]);
                return;
              }
              callback(null, pinned.address, pinned.family);
            },
          })
        : httpRequest({
            protocol: origin.protocol,
            hostname: origin.hostname,
            port: origin.port || undefined,
            method: options.method,
            path: options.path,
            lookup: (_hostname, options, callback) => {
              if (options.all === true) {
                const allCallback = callback as (
                  error: NodeJS.ErrnoException | null,
                  addresses: readonly LookupResult[],
                ) => void;
                allCallback(null, [{ address: pinned.address, family: pinned.family }]);
                return;
              }
              callback(null, pinned.address, pinned.family);
            },
          });

      const headers = options.headers;
      for (let index = 0; index + 1 < headers.length; index += 2) {
        request.setHeader(headers[index] ?? "", headers[index + 1] ?? "");
      }

      request.once("error", (error) => {
        if (typeof handler.onError === "function") {
          handler.onError(error);
          return;
        }
        handler.onHeaders(0, [], () => undefined, "");
      });
      request.once("response", (response: IncomingMessage) => {
        const rawHeaders = response.rawHeaders.map((header) => Buffer.from(header));
        handler.onHeaders(response.statusCode ?? 0, rawHeaders, () => undefined, response.statusMessage ?? "");
        response.on("data", (chunk: Buffer | string) => handler.onData(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)));
        response.once("end", () => handler.onComplete([]));
        response.once("error", (error) => handler.onError(error));
      });

      handler.onConnect((error?: Error) => {
        request.destroy(error);
      }, {});

      const body = options.body;
      if (body === undefined || body === null) {
        request.end();
        return;
      }
      if (typeof body === "string" || body instanceof Uint8Array) {
        request.end(body);
        return;
      }
      void (async () => {
        try {
          const iterable = body as AsyncIterable<Uint8Array>;
          for await (const chunk of iterable) {
            request.write(chunk);
          }
          request.end();
        } catch (error) {
          request.destroy(error instanceof Error ? error : new Error(String(error)));
        }
      })();
    },
    destroy(): void {},
    close(): void {},
  };
}

function headersToRecord(headers: IncomingHttpHeaders): Record<string, string> {
  const record: Record<string, string> = {};
  for (const [key, value] of Object.entries(headers)) {
    if (typeof value === "string") {
      record[key] = value;
    } else if (Array.isArray(value)) {
      record[key] = value.join(", ");
    }
  }
  return record;
}

async function fetchResource(
  context: EdgeGuardContext,
  url: string,
  method: "GET" | "HEAD" | "OPTIONS" | "POST" = "GET",
  headers: Readonly<Record<string, string>> = {},
  body?: Uint8Array,
): Promise<FetchedResource> {
  await acquireSlot();
  try {
    const target = new URL(url);
    if (target.protocol !== "http:" && target.protocol !== "https:") {
      throw new Error("Only HTTP and HTTPS targets are supported");
    }
    const addresses = await lookupAll(target.hostname);
    if (addresses.length === 0) {
      throw new Error(`No addresses resolved for ${target.hostname}`);
    }
    for (const address of addresses) {
      assertSafeAddress(address.address);
    }
    const pinned = addresses.find((address) => address.family === 4) ?? addresses[0];
    if (pinned === undefined) {
      throw new Error(`No address resolved for ${target.hostname}`);
    }

    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), TIMEOUT_MS);
    try {
      const init: FetchInitWithDispatcher = {
        method,
        headers: { "User-Agent": USER_AGENT, ...headers },
        redirect: "error",
        signal: controller.signal,
        dispatcher: createPinnedDispatcher(pinned),
        body: body === undefined
          ? undefined
          : body.buffer.slice(body.byteOffset, body.byteOffset + body.byteLength) as ArrayBuffer,
      };
      const response = await fetch(target, init as RequestInit);
      const chunks: Uint8Array[] = [];
      let bodyLength = 0;
      if (response.body === null && method !== "HEAD") {
        throw new Error("Response body is unavailable");
      }
      for await (const chunk of response.body ?? new ReadableStream<Uint8Array>({
        start(controller): void {
          controller.close();
        },
      })) {
        const bytes = chunk instanceof Uint8Array ? chunk : new Uint8Array(chunk);
        bodyLength += bytes.byteLength;
        if (bodyLength > MAX_BODY_BYTES) {
          controller.abort();
          throw new Error(`Response exceeded ${MAX_BODY_BYTES} bytes`);
        }
        chunks.push(bytes);
      }
      const responseBody = new Uint8Array(bodyLength);
      let offset = 0;
      for (const chunk of chunks) {
        responseBody.set(chunk, offset);
        offset += chunk.byteLength;
      }
      const resource: FetchedResource = {
        url: response.url,
        status: response.status,
        headers: headersToRecord(Object.fromEntries(response.headers.entries())),
        body: responseBody,
        fetchedAt: new Date().toISOString(),
      };
      context.fetchedResources.push(resource);
      return resource;
    } finally {
      clearTimeout(timeout);
    }

  } finally {
    releaseSlot();
  }
}

export async function run(context: EdgeGuardContext): Promise<void> {
  context.fetchResource = (url, method, headers, body) => fetchResource(context, url, method, headers, body);
  await fetchResource(context, context.targetUrl);
}
