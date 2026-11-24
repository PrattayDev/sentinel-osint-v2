import dns from "node:dns/promises";
import http from "node:http";
import https from "node:https";
import tls from "node:tls";
import ipaddr from "ipaddr.js";

export class SsrfBlockedError extends Error {
  public readonly code: string;
  constructor(message: string, code = "SSRF_BLOCKED") {
    super(message);
    this.name = "SsrfBlockedError";
    this.code = code;
  }
}

const PERMITTED_PORTS = new Set([80, 443, 8080, 8443]);

const BLOCKED_HOSTNAMES = new Set([
  "localhost",
  "localhost.localdomain",
  "ip6-localhost",
  "ip6-loopback",
  "metadata",
  "metadata.google.internal",
  "metadata.goog",
  "instance-data",
  "kube-dns",
  "kubernetes.default",
  "kubernetes.default.svc",
]);

const BLOCKED_HOSTNAME_SUFFIXES = [
  ".localhost",
  ".local",
  ".internal",
  ".home.arpa",
  ".corp",
  ".lan",
  ".intranet",
  ".svc.cluster.local",
];

/**
 * Checks whether an IPv4 or IPv6 address string is non-routable, internal,
 * loopback, link-local, CGNAT, multicast, reserved, documentation, or cloud metadata.
 * Unwraps IPv4-mapped IPv6, NAT64 (64:ff9b::/96), and 6to4 (2002::/16) addresses
 * to prevent address-family bypasses.
 */
export function isPublicRoutableIp(rawIp: string): {
  allowed: boolean;
  normalizedIp?: string;
  family?: 4 | 6;
  reason?: string;
} {
  const trimmed = rawIp.trim();
  if (!trimmed || trimmed.includes("%")) {
    return { allowed: false, reason: "Invalid IP or disallowed IPv6 zone identifier" };
  }
  if (!ipaddr.isValid(trimmed)) {
    return { allowed: false, reason: "Malformed IP address" };
  }

  let parsed: ipaddr.IPv4 | ipaddr.IPv6;
  try {
    parsed = ipaddr.parse(trimmed);
  } catch {
    return { allowed: false, reason: "Unable to parse IP address" };
  }

  // Unwrap IPv4-mapped IPv6 (e.g., ::ffff:127.0.0.1 or ::ffff:169.254.169.254)
  if (parsed.kind() === "ipv6") {
    const v6 = parsed as ipaddr.IPv6;
    if (v6.isIPv4MappedAddress()) {
      const innerV4 = v6.toIPv4Address().toString();
      const innerCheck = isPublicRoutableIp(innerV4);
      if (!innerCheck.allowed) {
        return {
          allowed: false,
          reason: `IPv4-mapped IPv6 address resolves to restricted IPv4 (${innerCheck.reason})`,
        };
      }
      return { allowed: true, normalizedIp: v6.toNormalizedString(), family: 6 };
    }

    const bytes = v6.toByteArray();
    // NAT64 Well-Known Prefix 64:ff9b::/96 and Local-Use 64:ff9b:1::/48
    if (bytes[0] === 0x00 && bytes[1] === 0x64 && bytes[2] === 0xff && bytes[3] === 0x9b) {
      const embeddedV4 = `${bytes[12]}.${bytes[13]}.${bytes[14]}.${bytes[15]}`;
      const innerCheck = isPublicRoutableIp(embeddedV4);
      if (!innerCheck.allowed) {
        return {
          allowed: false,
          reason: `NAT64 address embeds restricted IPv4 (${innerCheck.reason})`,
        };
      }
      return { allowed: false, reason: "NAT64 translation prefix is blocked" };
    }

    // 6to4 prefix 2002::/16 embeds IPv4 in bytes 2..5
    if (bytes[0] === 0x20 && bytes[1] === 0x02) {
      const embeddedV4 = `${bytes[2]}.${bytes[3]}.${bytes[4]}.${bytes[5]}`;
      const innerCheck = isPublicRoutableIp(embeddedV4);
      if (!innerCheck.allowed) {
        return {
          allowed: false,
          reason: `6to4 address embeds restricted IPv4 (${innerCheck.reason})`,
        };
      }
    }

    // Explicit AWS IPv6 IMDSv2 check (fd00:ec2::254 is covered by uniqueLocal, but explicitly named)
    const norm = v6.toNormalizedString();
    if (norm === "fd00:ec2:0:0:0:0:0:254") {
      return { allowed: false, reason: "Cloud metadata IPv6 address is blocked" };
    }

    const range = v6.range();
    if (range !== "unicast") {
      return { allowed: false, reason: `Non-public IPv6 range (${range}) is blocked` };
    }

    // Block discard-only prefix 100::/64 (RFC 6666)
    if (
      bytes[0] === 0x01 &&
      bytes[1] === 0x00 &&
      bytes[2] === 0x00 &&
      bytes[3] === 0x00 &&
      bytes[4] === 0x00 &&
      bytes[5] === 0x00 &&
      bytes[6] === 0x00 &&
      bytes[7] === 0x00
    ) {
      return { allowed: false, reason: "RFC 6666 discard prefix 100::/64 is blocked" };
    }

    // Block documentation 2001:db8::/32
    if (bytes[0] === 0x20 && bytes[1] === 0x01 && bytes[2] === 0x0d && bytes[3] === 0xb8) {
      return { allowed: false, reason: "RFC 3849 documentation IPv6 range is blocked" };
    }

    return { allowed: true, normalizedIp: norm, family: 6 };
  }

  // IPv4 validation
  const v4 = parsed as ipaddr.IPv4;
  const octets = v4.octets;

  // Explicit Cloud Metadata check (169.254.169.254 / 169.254.170.2 / 100.100.100.200 Alibaba IMDS)
  if (
    (octets[0] === 169 && octets[1] === 254) ||
    (octets[0] === 100 && octets[1] === 100 && octets[2] === 100 && octets[3] === 200)
  ) {
    return { allowed: false, reason: "Cloud metadata / link-local endpoint is blocked" };
  }

  const range = v4.range();
  if (range !== "unicast") {
    return { allowed: false, reason: `Non-public IPv4 range (${range}) is blocked` };
  }

  // Block RFC 2544 benchmarking 198.18.0.0/15 & IETF protocol assignments 192.0.0.0/24
  if (octets[0] === 198 && (octets[1] === 18 || octets[1] === 19)) {
    return { allowed: false, reason: "Benchmarking IPv4 range 198.18.0.0/15 is blocked" };
  }
  if (octets[0] === 192 && octets[1] === 0 && octets[2] === 0) {
    return { allowed: false, reason: "Reserved IETF IPv4 range 192.0.0.0/24 is blocked" };
  }

  return { allowed: true, normalizedIp: v4.toString(), family: 4 };
}

export interface DnsResolverFn {
  (hostname: string): Promise<Array<{ address: string; family: 4 | 6 }>>;
}

export const defaultDnsResolver: DnsResolverFn = async (hostname: string) => {
  const results = await dns.lookup(hostname, { all: true, verbatim: true });
  return results.map((r) => ({
    address: r.address,
    family: r.family === 6 ? 6 : 4,
  }));
};

export interface ValidatedDestination {
  url: URL;
  hostname: string;
  port: number;
  pinnedIp: string;
  pinnedFamily: 4 | 6;
  allValidatedIps: string[];
}

export async function validateSafeUrlDestination(
  rawUrl: string,
  resolver: DnsResolverFn = defaultDnsResolver
): Promise<ValidatedDestination> {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new SsrfBlockedError("Invalid URL syntax", "INVALID_URL");
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new SsrfBlockedError(
      `Unsupported URL protocol '${parsed.protocol}'. Only http: and https: are allowed.`,
      "UNSUPPORTED_PROTOCOL"
    );
  }

  if (parsed.username || parsed.password) {
    throw new SsrfBlockedError(
      "URLs containing embedded user credentials are prohibited.",
      "CREDENTIALS_IN_URL"
    );
  }

  const defaultPort = parsed.protocol === "https:" ? 443 : 80;
  const port = parsed.port ? Number(parsed.port) : defaultPort;
  if (!Number.isInteger(port) || !PERMITTED_PORTS.has(port)) {
    throw new SsrfBlockedError(
      `Destination port ${port} is restricted by SSRF egress policy.`,
      "RESTRICTED_PORT"
    );
  }

  // Strip surrounding IPv6 brackets from URL.hostname if present
  const rawHost = parsed.hostname.replace(/^\[|\]$/g, "").toLowerCase().replace(/\.$/, "");
  if (!rawHost) {
    throw new SsrfBlockedError("Empty destination hostname", "INVALID_HOST");
  }

  if (BLOCKED_HOSTNAMES.has(rawHost)) {
    throw new SsrfBlockedError(
      `Destination host '${rawHost}' is blocked (internal/metadata host).`,
      "BLOCKED_HOSTNAME"
    );
  }

  for (const suffix of BLOCKED_HOSTNAME_SUFFIXES) {
    if (rawHost.endsWith(suffix)) {
      throw new SsrfBlockedError(
        `Destination host '${rawHost}' matches restricted internal suffix '${suffix}'.`,
        "BLOCKED_HOSTNAME_SUFFIX"
      );
    }
  }

  // Reject integer/octal/hex single-label IPv4 obfuscation (e.g., http://2130706433 or http://0x7f000001)
  if (/^(0x[0-9a-f]+|\d+)$/i.test(rawHost)) {
    throw new SsrfBlockedError(
      "Numeric/hexadecimal obfuscated IP hostnames are prohibited.",
      "OBFUSCATED_IP"
    );
  }

  // Direct IP literal check
  if (ipaddr.isValid(rawHost)) {
    const check = isPublicRoutableIp(rawHost);
    if (!check.allowed || !check.normalizedIp || !check.family) {
      throw new SsrfBlockedError(
        `Destination IP '${rawHost}' blocked: ${check.reason}`,
        "RESTRICTED_IP"
      );
    }
    return {
      url: parsed,
      hostname: rawHost,
      port,
      pinnedIp: check.normalizedIp,
      pinnedFamily: check.family,
      allValidatedIps: [check.normalizedIp],
    };
  }

  // Reject single-label hostnames without dots (internal intranet hosts)
  if (!rawHost.includes(".")) {
    throw new SsrfBlockedError(
      "Single-label internal hostnames without a public TLD are blocked.",
      "INTERNAL_SINGLE_LABEL"
    );
  }

  let records: Array<{ address: string; family: 4 | 6 }>;
  try {
    records = await resolver(rawHost);
  } catch (err) {
    throw new SsrfBlockedError(
      `DNS resolution failed for '${rawHost}': ${(err as Error).message}`,
      "DNS_RESOLUTION_FAILED"
    );
  }

  if (!records || records.length === 0) {
    throw new SsrfBlockedError(`No DNS records resolved for '${rawHost}'.`, "DNS_EMPTY");
  }

  // EVERY resolved IP address must be public & routable (prevents round-robin DNS rebinding)
  const validatedIps: Array<{ ip: string; family: 4 | 6 }> = [];
  for (const rec of records) {
    const check = isPublicRoutableIp(rec.address);
    if (!check.allowed || !check.normalizedIp || !check.family) {
      throw new SsrfBlockedError(
        `Host '${rawHost}' resolved to restricted IP '${rec.address}': ${check.reason}`,
        "DNS_RESOLVED_RESTRICTED_IP"
      );
    }
    validatedIps.push({ ip: check.normalizedIp, family: check.family });
  }

  // Prefer IPv4 first for reliable public egress if available, while pinning the exact validated IP
  const preferred = validatedIps.find((v) => v.family === 4) ?? validatedIps[0];

  return {
    url: parsed,
    hostname: rawHost,
    port,
    pinnedIp: preferred.ip,
    pinnedFamily: preferred.family,
    allValidatedIps: validatedIps.map((v) => v.ip),
  };
}

export interface SafeHttpHop {
  step: number;
  url: string;
  pinnedIp: string;
  statusCode: number;
  location?: string;
}

export interface SafeHttpResponse {
  finalUrl: string;
  finalPinnedIp: string;
  statusCode: number;
  headers: Record<string, string>;
  body: Buffer;
  hops: SafeHttpHop[];
  elapsedMs: number;
}

export interface SafeFetchOptions {
  method?: "GET" | "HEAD";
  headers?: Record<string, string>;
  maxRedirects?: number;
  maxBytes?: number;
  timeoutMs?: number;
  signal?: AbortSignal;
  resolver?: DnsResolverFn;
}

function executeSinglePinnedRequest(
  dest: ValidatedDestination,
  options: {
    method: "GET" | "HEAD";
    headers: Record<string, string>;
    maxBytes: number;
    timeoutMs: number;
    signal?: AbortSignal;
  }
): Promise<{ statusCode: number; headers: Record<string, string>; body: Buffer }> {
  return new Promise((resolve, reject) => {
    const isHttps = dest.url.protocol === "https:";
    const transport = isHttps ? https : http;

    const lookup = (
      _hostname: string,
      lookupOpts: unknown,
      cb: (err: NodeJS.ErrnoException | null, address: string | Array<{ address: string; family: number }>, family?: number) => void
    ) => {
      const wantsAll =
        typeof lookupOpts === "object" &&
        lookupOpts !== null &&
        "all" in lookupOpts &&
        Boolean((lookupOpts as { all?: boolean }).all);
      if (wantsAll) {
        cb(null, [{ address: dest.pinnedIp, family: dest.pinnedFamily }]);
      } else {
        cb(null, dest.pinnedIp, dest.pinnedFamily);
      }
    };

    const req = transport.request(
      {
        protocol: dest.url.protocol,
        hostname: dest.hostname,
        port: dest.port,
        path: `${dest.url.pathname}${dest.url.search}`,
        method: options.method,
        headers: {
          "User-Agent": "SentinelOSINT-SafeInspector/1.0 (+Defensive-OSINT)",
          Accept: "text/html,application/xhtml+xml,application/json,text/plain;q=0.9,*/*;q=0.5",
          "Accept-Encoding": "identity",
          Host: dest.url.host,
          ...options.headers,
        },
        lookup: lookup as never,
        servername: ipaddr.isValid(dest.hostname) ? undefined : dest.hostname,
        timeout: options.timeoutMs,
      },
      (res) => {
        const flatHeaders: Record<string, string> = {};
        for (const [key, val] of Object.entries(res.headers)) {
          if (Array.isArray(val)) {
            flatHeaders[key.toLowerCase()] = val.join(", ");
          } else if (typeof val === "string") {
            flatHeaders[key.toLowerCase()] = val;
          }
        }

        const contentLength = flatHeaders["content-length"]
          ? Number(flatHeaders["content-length"])
          : undefined;
        if (
          options.method !== "HEAD" &&
          contentLength !== undefined &&
          Number.isFinite(contentLength) &&
          contentLength > options.maxBytes
        ) {
          res.destroy();
          reject(
            new SsrfBlockedError(
              `Response Content-Length (${contentLength} bytes) exceeds maximum limit of ${options.maxBytes} bytes.`,
              "RESPONSE_TOO_LARGE"
            )
          );
          return;
        }

        const chunks: Buffer[] = [];
        let received = 0;

        res.on("data", (chunk: Buffer) => {
          received += chunk.length;
          if (received > options.maxBytes) {
            res.destroy();
            reject(
              new SsrfBlockedError(
                `Response stream exceeded maximum allowed size of ${options.maxBytes} bytes.`,
                "RESPONSE_TOO_LARGE"
              )
            );
            return;
          }
          chunks.push(chunk);
        });

        res.on("end", () => {
          resolve({
            statusCode: res.statusCode ?? 0,
            headers: flatHeaders,
            body: Buffer.concat(chunks),
          });
        });

        res.on("error", (err) => reject(err));
      }
    );

    const timer = setTimeout(() => {
      req.destroy(new SsrfBlockedError(`Request timed out after ${options.timeoutMs}ms`, "TIMEOUT"));
    }, options.timeoutMs);

    const onAbort = () => {
      req.destroy(new SsrfBlockedError("Request cancelled by caller", "CANCELLED"));
    };

    if (options.signal) {
      if (options.signal.aborted) {
        clearTimeout(timer);
        req.destroy();
        reject(new SsrfBlockedError("Request cancelled by caller", "CANCELLED"));
        return;
      }
      options.signal.addEventListener("abort", onAbort, { once: true });
    }

    req.on("timeout", () => {
      req.destroy(new SsrfBlockedError(`Socket timed out after ${options.timeoutMs}ms`, "TIMEOUT"));
    });

    req.on("error", (err) => {
      clearTimeout(timer);
      if (options.signal) options.signal.removeEventListener("abort", onAbort);
      reject(err);
    });

    req.on("close", () => {
      clearTimeout(timer);
      if (options.signal) options.signal.removeEventListener("abort", onAbort);
    });

    req.end();
  });
}

/**
 * Performs an SSRF-hardened, DNS-rebinding-immune HTTP/HTTPS fetch with manual
 * hop-by-hop redirect validation, strict timeouts, and byte size enforcement.
 */
export async function safeHttpInspect(
  initialUrl: string,
  options: SafeFetchOptions = {}
): Promise<SafeHttpResponse> {
  const maxRedirects = options.maxRedirects ?? 5;
  const maxBytes = options.maxBytes ?? 1_048_576; // 1 MiB default cap
  const timeoutMs = options.timeoutMs ?? 8_000;
  const method = options.method ?? "GET";
  const resolver = options.resolver ?? defaultDnsResolver;

  const started = Date.now();
  const hops: SafeHttpHop[] = [];
  let currentUrl = initialUrl;

  for (let hopIndex = 0; hopIndex <= maxRedirects; hopIndex++) {
    const dest = await validateSafeUrlDestination(currentUrl, resolver);
    const res = await executeSinglePinnedRequest(dest, {
      method,
      headers: options.headers ?? {},
      maxBytes,
      timeoutMs,
      signal: options.signal,
    });

    const isRedirect =
      [301, 302, 303, 307, 308].includes(res.statusCode) && Boolean(res.headers["location"]);

    hops.push({
      step: hopIndex + 1,
      url: dest.url.toString(),
      pinnedIp: dest.pinnedIp,
      statusCode: res.statusCode,
      location: res.headers["location"],
    });

    if (!isRedirect) {
      return {
        finalUrl: dest.url.toString(),
        finalPinnedIp: dest.pinnedIp,
        statusCode: res.statusCode,
        headers: res.headers,
        body: res.body,
        hops,
        elapsedMs: Date.now() - started,
      };
    }

    if (hopIndex === maxRedirects) {
      throw new SsrfBlockedError(
        `Redirect chain exceeded maximum limit of ${maxRedirects} hops.`,
        "TOO_MANY_REDIRECTS"
      );
    }

    const nextLocation = res.headers["location"]!;
    try {
      currentUrl = new URL(nextLocation, dest.url).toString();
    } catch {
      throw new SsrfBlockedError("Malformed redirect Location header", "INVALID_REDIRECT");
    }
  }

  throw new SsrfBlockedError("Redirect limit exceeded", "TOO_MANY_REDIRECTS");
}

export interface SafeTlsCertificateInfo {
  hostname: string;
  pinnedIp: string;
  port: number;
  protocol: string | null;
  cipherName: string | null;
  subject: Record<string, string | string[]>;
  issuer: Record<string, string | string[]>;
  subjectAltNames: string[];
  validFrom: string;
  validTo: string;
  daysRemaining: number;
  isExpired: boolean;
  serialNumber: string;
  fingerprint256: string;
  authorized: boolean;
  authorizationError?: string;
}

export async function safeTlsInspect(
  hostnameOrUrl: string,
  timeoutMs = 8_000,
  resolver: DnsResolverFn = defaultDnsResolver
): Promise<SafeTlsCertificateInfo> {
  const targetUrl = hostnameOrUrl.includes("://")
    ? hostnameOrUrl
    : `https://${hostnameOrUrl.trim()}`;
  const dest = await validateSafeUrlDestination(targetUrl, resolver);
  if (dest.url.protocol !== "https:") {
    throw new SsrfBlockedError("TLS inspection requires an https:// destination", "NOT_HTTPS");
  }

  return new Promise((resolve, reject) => {
    const socket = tls.connect({
      host: dest.pinnedIp,
      port: dest.port,
      servername: ipaddr.isValid(dest.hostname) ? undefined : dest.hostname,
      rejectUnauthorized: false, // Allows inspecting expired/self-signed certs while reporting socket.authorized honestly
      timeout: timeoutMs,
    });

    const timer = setTimeout(() => {
      socket.destroy(new SsrfBlockedError(`TLS handshake timed out after ${timeoutMs}ms`, "TIMEOUT"));
    }, timeoutMs);

    socket.once("secureConnect", () => {
      clearTimeout(timer);
      try {
        const cert = socket.getPeerCertificate(false);
        const cipher = socket.getCipher();
        const protocol = socket.getProtocol();
        const authorized = socket.authorized;
        const authErr = socket.authorizationError
          ? String(socket.authorizationError)
          : undefined;
        socket.end();

        if (!cert || Object.keys(cert).length === 0) {
          reject(new Error("Target did not present an X.509 peer certificate."));
          return;
        }

        const sanRaw = cert.subjectaltname || "";
        const sans = sanRaw
          .split(",")
          .map((part) => part.trim())
          .filter(Boolean)
          .map((part) => part.replace(/^(DNS|IP Address):/i, "").trim());

        const validToDate = new Date(cert.valid_to);
        const daysRemaining = Math.floor((validToDate.getTime() - Date.now()) / 86_400_000);

        resolve({
          hostname: dest.hostname,
          pinnedIp: dest.pinnedIp,
          port: dest.port,
          protocol,
          cipherName: cipher?.name ?? null,
          subject: (cert.subject as unknown as Record<string, string | string[]>) ?? {},
          issuer: (cert.issuer as unknown as Record<string, string | string[]>) ?? {},
          subjectAltNames: Array.from(new Set(sans)),
          validFrom: cert.valid_from,
          validTo: cert.valid_to,
          daysRemaining,
          isExpired: daysRemaining < 0,
          serialNumber: cert.serialNumber ?? "",
          fingerprint256: cert.fingerprint256 ?? "",
          authorized,
          authorizationError: authErr,
        });
      } catch (err) {
        socket.destroy();
        reject(err);
      }
    });

    socket.once("timeout", () => {
      clearTimeout(timer);
      socket.destroy();
      reject(new SsrfBlockedError(`TLS socket timed out after ${timeoutMs}ms`, "TIMEOUT"));
    });

    socket.once("error", (err) => {
      clearTimeout(timer);
      socket.destroy();
      reject(err);
    });
  });
}
