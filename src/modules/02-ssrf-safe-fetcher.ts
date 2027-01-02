import { lookup } from "node:dns";
import { request as httpRequest } from "node:http";
import { request as httpsRequest } from "node:https";
import type { ClientRequest, IncomingHttpHeaders, IncomingMessage } from "node:http";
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
  onConnect?(abort: (error?: Error) => void, context: object): void;
  onHeaders?(statusCode: number, headers: readonly Buffer[], resume: () => void, statusText: string): void;
  onData?(chunk: Buffer): void;
  onComplete?(trailers: readonly Buffer[]): void;
  onError?(error: Error): void;
  onRequestStart?(controller: NewRequestController): void;
  onResponseStarted?(): void;
  onResponseStart?(controller: NewResponseController, statusCode: number, headers: readonly (Buffer | string)[], statusText: string): void;
  onResponseData?(controller: NewResponseController, chunk: Buffer): void;
  onResponseEnd?(): void;
  onResponseError?(controller: NewResponseController, error: Error): void;
}

interface Dispatcher {
  dispatch(options: DispatcherOptions, handler: DispatcherHandler): void;
  destroy(): void;
  close(): void;
}

interface FetchInitWithDispatcher extends RequestInit {
  readonly dispatcher?: Dispatcher;
}

interface LookupResult {
  readonly address: string;
  readonly family: 4 | 6;
}

interface NewRequestController {
  readonly connection: {
    destroyed: boolean;
    abort(reason?: unknown): void;
  };
  abort(reason?: unknown): void;
  on(event: "terminated", listener: (reason?: unknown) => void): void;
  off(event: "terminated", listener: (reason?: unknown) => void): void;
}

interface NewResponseController {
  readonly rawHeaders: readonly string[];
  resume(): void;
  pause(): void;
  abort(reason?: unknown): void;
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
  return isInRange(address, "0.0.0.0", "0.255.255.255")
    || isInRange(address, "10.0.0.0", "10.255.255.255")
    || isInRange(address, "100.64.0.0", "100.127.255.255")
    || isInRange(address, "127.0.0.0", "127.255.255.255")
    || isInRange(address, "169.254.0.0", "169.254.255.255")
    || isInRange(address, "172.16.0.0", "172.31.255.255")
    || isInRange(address, "192.0.0.0", "192.0.0.255")
    || isInRange(address, "192.0.2.0", "192.0.2.255")
    || isInRange(address, "192.88.99.0", "192.88.99.255")
    || isInRange(address, "192.168.0.0", "192.168.255.255")
    || isInRange(address, "198.18.0.0", "198.19.255.255")
    || isInRange(address, "198.51.100.0", "198.51.100.255")
    || isInRange(address, "203.0.113.0", "203.0.113.255")
    || isInRange(address, "224.0.0.0", "239.255.255.255")
    || isInRange(address, "240.0.0.0", "255.255.255.255");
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
  const secondHextet = normalized.split(":")[1] ?? "";
  const secondValue = secondHextet === "" ? 0 : Number.parseInt(secondHextet, 16);
  const secondIsSpecial = Number.isInteger(secondValue) && secondValue <= 0x01ff;
  return normalized === "::"
    || normalized === "::1"
    || normalized.startsWith("::")
    || normalized.startsWith("fc")
    || normalized.startsWith("fd")
    || normalized.startsWith("fe8")
    || normalized.startsWith("fe9")
    || normalized.startsWith("fea")
    || normalized.startsWith("feb")
    || normalized.startsWith("fec")
    || normalized.startsWith("fed")
    || normalized.startsWith("fee")
    || normalized.startsWith("fef")
    || normalized.startsWith("ff")
    || normalized.startsWith("64:ff9b:")
    || normalized.startsWith("100::")
    || normalized.startsWith("2002:")
    || normalized.startsWith("5f00:")
    || normalized.startsWith("2001:db8:")
    || normalized.startsWith("2001:10:")
    || normalized.startsWith("2001:20:")
    || (normalized.startsWith("2001:") && secondIsSpecial)
    || (normalized.startsWith("3fff:") && Number.isInteger(secondValue) && secondValue <= 0x0fff);
}

export function assertSafeAddress(address: string): void {
  const loopbackTestOptIn = process.env["EDGE_GUARD_ALLOW_LOOPBACK_TEST"] === "1"
    && address === "127.0.0.1";
  if (isIpv4Address(address) && isBlockedIpv4(address) && !loopbackTestOptIn) {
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

function destroyRequest(request: ClientRequest, reason?: unknown): void {
  request.destroy(reason instanceof Error ? reason : reason === undefined ? undefined : new Error(String(reason)));
}

function newRequestController(request: ClientRequest): NewRequestController {
  return {
    connection: {
      destroyed: false,
      abort: (reason?: unknown) => destroyRequest(request, reason),
    },
    abort: (reason?: unknown) => destroyRequest(request, reason),
    on: () => undefined,
    off: () => undefined,
  };
}

function newResponseController(request: ClientRequest, response?: IncomingMessage): NewResponseController {
  return {
    rawHeaders: response?.rawHeaders ?? [],
    resume: () => response?.resume(),
    pause: () => response?.pause(),
    abort: (reason?: unknown) => {
      if (response !== undefined) {
        response.destroy(reason instanceof Error ? reason : reason === undefined ? undefined : new Error(String(reason)));
        return;
      }
      destroyRequest(request, reason);
    },
  };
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
        if (typeof handler.onResponseError === "function") {
          handler.onResponseError(newResponseController(request), error);
          return;
        }
        throw error;
      });
      request.once("response", (response: IncomingMessage) => {
        const rawHeaders = response.rawHeaders.map((header) => Buffer.from(header));
        const statusCode = response.statusCode ?? 0;
        const statusText = response.statusMessage ?? "";
        const responseController = newResponseController(request, response);
        if (typeof handler.onHeaders === "function") {
          handler.onHeaders(statusCode, rawHeaders, () => undefined, statusText);
          response.on("data", (chunk: Buffer | string) => handler.onData?.(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)));
          response.once("end", () => handler.onComplete?.([]));
          response.once("error", (error) => handler.onError?.(error));
          return;
        }
        if (typeof handler.onResponseStart === "function") {
          handler.onResponseStarted?.();
          handler.onResponseStart(responseController, statusCode, response.rawHeaders, statusText);
          response.on("data", (chunk: Buffer | string) => handler.onResponseData?.(
            responseController,
            Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk),
          ));
          response.once("end", () => handler.onResponseEnd?.());
          response.once("error", (error) => handler.onResponseError?.(responseController, error));
          return;
        }
        throw new Error("Unsupported native fetch dispatcher handler");
      });

      if (typeof handler.onConnect === "function") {
        handler.onConnect((error?: Error) => {
          request.destroy(error);
        }, {});
      } else if (typeof handler.onRequestStart === "function") {
        handler.onRequestStart(newRequestController(request));
      } else {
        throw new Error("Unsupported native fetch dispatcher handler");
      }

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

async function fetchLoopbackTestResource(
  context: EdgeGuardContext,
  target: URL,
  method: "GET" | "HEAD" | "OPTIONS" | "POST",
  headers: Readonly<Record<string, string>>,
  body?: Uint8Array,
): Promise<FetchedResource> {
  return new Promise((resolve, reject) => {
    const request = target.protocol === "https:"
      ? httpsRequest({
          protocol: target.protocol,
          hostname: target.hostname,
          port: target.port || undefined,
          method,
          path: target.pathname + target.search,
        })
      : httpRequest({
          protocol: target.protocol,
          hostname: target.hostname,
          port: target.port || undefined,
          method,
          path: target.pathname + target.search,
        });
    const timeout = setTimeout(() => request.destroy(new Error("Request timeout")), TIMEOUT_MS);
    request.setHeader("User-Agent", USER_AGENT);
    for (const [key, value] of Object.entries(headers)) {
      request.setHeader(key, value);
    }
    request.once("error", (error) => {
      clearTimeout(timeout);
      reject(error);
    });
    request.once("response", (response: IncomingMessage) => {
      const chunks: Uint8Array[] = [];
      let bodyLength = 0;
      response.on("data", (chunk: Buffer | string) => {
        const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        bodyLength += bytes.byteLength;
        if (bodyLength > MAX_BODY_BYTES) {
          request.destroy(new Error(`Response exceeded ${MAX_BODY_BYTES} bytes`));
          return;
        }
        chunks.push(bytes);
      });
      response.once("error", (error) => {
        clearTimeout(timeout);
        reject(error);
      });
      response.once("end", () => {
        clearTimeout(timeout);
        const responseBody = new Uint8Array(bodyLength);
        let offset = 0;
        for (const chunk of chunks) {
          responseBody.set(chunk, offset);
          offset += chunk.byteLength;
        }
        const resource: FetchedResource = {
          url: target.href,
          status: response.statusCode ?? 0,
          headers: headersToRecord(response.headers),
          body: responseBody,
          fetchedAt: new Date().toISOString(),
        };
        context.fetchedResources.push(resource);
        resolve(resource);
      });
    });
    if (body === undefined) {
      request.end();
      return;
    }
    request.end(body);
  });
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
      const loopbackTestOptIn = process.env["EDGE_GUARD_ALLOW_LOOPBACK_TEST"] === "1"
        && target.hostname === "127.0.0.1";
      if (loopbackTestOptIn) {
        return await fetchLoopbackTestResource(context, target, method, headers, body);
      }
      const init: FetchInitWithDispatcher = {
        method,
        headers: { "User-Agent": USER_AGENT, ...headers },
        redirect: "error",
        signal: controller.signal,
        dispatcher: loopbackTestOptIn ? undefined : createPinnedDispatcher(pinned),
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
  context.resolvePinnedAddress = async (hostname) => {
    const addresses = await lookupAll(hostname);
    if (addresses.length === 0) {
      throw new Error(`No addresses resolved for ${hostname}`);
    }
    for (const address of addresses) {
      assertSafeAddress(address.address);
    }
    const pinned = addresses.find((address) => address.family === 4) ?? addresses[0];
    if (pinned === undefined) {
      throw new Error(`No address resolved for ${hostname}`);
    }
    return pinned.address;
  };
  await fetchResource(context, context.targetUrl);
}
