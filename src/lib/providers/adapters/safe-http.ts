import * as cheerio from "cheerio";
import { sha256Hex } from "@/lib/auth/crypto";
import { sanitizeUntrustedText } from "@/lib/security/sanitize";
import {
  safeHttpInspect,
  SsrfBlockedError,
  type SafeFetchOptions,
  type SafeHttpResponse,
} from "@/lib/security/ssrf-guard";
import { validateAndNormalizeDomain, validateAndNormalizeUrl } from "@/lib/providers/validators";
import type {
  ExtractedEntity,
  ExtractedRelationship,
  InvestigationContext,
  NormalizedFinding,
  OsintProvider,
  ProviderResult,
  SourceCitation,
} from "@/lib/providers/types";

const SECURITY_HEADERS = [
  "strict-transport-security",
  "content-security-policy",
  "x-frame-options",
  "x-content-type-options",
  "referrer-policy",
  "permissions-policy",
  "cross-origin-opener-policy",
] as const;

function detectPassiveTechnologies(
  headers: Record<string, string>,
  htmlSnippet: string,
  $: cheerio.CheerioAPI
): string[] {
  const detected = new Set<string>();
  const server = (headers["server"] ?? "").toLowerCase();
  const poweredBy = (headers["x-powered-by"] ?? "").toLowerCase();

  if (server.includes("cloudflare") || headers["cf-ray"]) detected.add("Cloudflare CDN/WAF");
  if (server.includes("nginx")) detected.add("Nginx");
  if (server.includes("apache")) detected.add("Apache HTTP Server");
  if (server.includes("vercel") || headers["x-vercel-id"]) detected.add("Vercel");
  if (headers["x-amz-cf-id"] || server.includes("cloudfront")) detected.add("Amazon CloudFront");
  if (headers["x-fastly-request-id"] || headers["via"]?.toLowerCase().includes("varnish"))
    detected.add("Fastly / Varnish");
  if (headers["x-github-request-id"]) detected.add("GitHub Pages / Infrastructure");
  if (poweredBy.includes("next.js") || htmlSnippet.includes("/_next/static/"))
    detected.add("Next.js");
  if (poweredBy.includes("express")) detected.add("Express.js");
  if (poweredBy.includes("php")) detected.add("PHP");
  if (poweredBy.includes("asp.net")) detected.add("ASP.NET");

  const generator = sanitizeUntrustedText($('meta[name="generator"]').attr("content") ?? "", 120);
  if (generator) detected.add(`Generator: ${generator}`);
  if (htmlSnippet.includes("wp-content/")) detected.add("WordPress");

  return Array.from(detected);
}

export function createSafeHttpProvider(
  httpFn: (url: string, opts?: SafeFetchOptions) => Promise<SafeHttpResponse> = safeHttpInspect
): OsintProvider<string> {
  return {
    id: "safe-http",
    name: "SSRF-Guarded HTTP Metadata, Security Headers & Disclosure Inspector",
    category: "Web, Domain & Security Posture",
    supportedTypes: ["url", "domain"],
    requiresApiKey: false,
    apiKeyEnvVars: [],
    freeTierAvailable: true,
    commercialNote: "Built-in SSRF-pinned passive HTTP response & security.txt analyzer.",
    dataSentDisclosure: "Issues a standard GET request to the validated public URL (max 5 redirects, 1 MB cap).",
    isExternalSubmission: true,

    isConfigured() {
      return true;
    },

    validateInput(input: unknown): string {
      if (typeof input !== "string" || !input.trim()) {
        throw new Error("Expected URL or domain");
      }
      return input.trim();
    },

    async execute(input: string, context: InvestigationContext): Promise<ProviderResult> {
      const started = Date.now();
      const nowIso = new Date().toISOString();

      try {
        let initialUrl: string;
        let domainName: string;
        if (context.targetType === "url") {
          const u = validateAndNormalizeUrl(input);
          initialUrl = u.normalizedUrl;
          domainName = u.hostname;
        } else {
          const d = validateAndNormalizeDomain(input);
          initialUrl = `https://${d.asciiDomain}`;
          domainName = d.asciiDomain;
        }

        const resp = await httpFn(initialUrl, {
          method: "GET",
          maxRedirects: 5,
          maxBytes: 1_048_576,
          timeoutMs: 8_000,
          signal: context.signal,
        });

        const sourceKey = `safe-http:${resp.finalUrl}`;
        const findings: NormalizedFinding[] = [];
        const entities: ExtractedEntity[] = [];
        const relationships: ExtractedRelationship[] = [];
        const sources: SourceCitation[] = [
          {
            key: sourceKey,
            providerId: this.id,
            sourceName: "Sentinel Safe HTTP Inspector",
            sourceUrl: resp.finalUrl,
            sourceType: "http_inspection",
            queriedAt: nowIso,
            observedAt: nowIso,
            citationLabel: `HTTP ${resp.statusCode} from ${resp.finalUrl} (${resp.finalPinnedIp})`,
            contentHash: sha256Hex(resp.body),
          },
        ];

        const finalHost = new URL(resp.finalUrl).hostname.toLowerCase();
        entities.push(
          {
            entityType: "url",
            canonicalValue: resp.finalUrl,
            label: resp.finalUrl,
            confidence: "confirmed",
          },
          {
            entityType: "domain",
            canonicalValue: finalHost,
            label: finalHost,
            confidence: "confirmed",
          },
          {
            entityType: "ip",
            canonicalValue: resp.finalPinnedIp,
            label: resp.finalPinnedIp,
            confidence: "confirmed",
          }
        );

        relationships.push(
          {
            sourceType: "url",
            sourceValue: resp.finalUrl,
            targetType: "domain",
            targetValue: finalHost,
            relationshipType: "url_belongs_to_domain",
            confidence: "confirmed",
            sourceKey,
            observedAt: nowIso,
          },
          {
            sourceType: "domain",
            sourceValue: finalHost,
            targetType: "ip",
            targetValue: resp.finalPinnedIp,
            relationshipType: "resolves_to_ip",
            confidence: "confirmed",
            sourceKey,
            observedAt: nowIso,
          }
        );

        // WEB-02: Redirect Chain Inspection
        if (context.targetType === "url" || resp.hops.length > 1) {
          findings.push({
            providerId: this.id,
            module: "web",
            featureCode: "WEB-02",
            category: "Redirect Chain Inspection",
            title:
              resp.hops.length > 1
                ? `Redirect chain traversed ${resp.hops.length - 1} hop(s) -> HTTP ${resp.statusCode}`
                : `Direct response without redirects (HTTP ${resp.statusCode})`,
            summary: resp.hops
              .map((h) => `[${h.step}] ${h.statusCode} ${h.url} (${h.pinnedIp})`)
              .join(" -> "),
            severity: "info",
            confidence: "confirmed",
            sensitivity: "public",
            attributes: {
              hopCount: resp.hops.length - 1,
              hops: resp.hops,
              finalUrl: resp.finalUrl,
            },
            sourceKey,
            observedAt: nowIso,
            queriedAt: nowIso,
            dedupKey: `web-02:${initialUrl}`,
          });
        }

        // WEB-03: HTTP Response Metadata
        const contentType = sanitizeUntrustedText(resp.headers["content-type"] ?? "unknown", 160);
        findings.push({
          providerId: this.id,
          module: context.targetType === "domain" ? "domain" : "web",
          featureCode: "WEB-03",
          category: "HTTP Response Metadata",
          title: `HTTP ${resp.statusCode} (${contentType.split(";")[0]}) in ${resp.elapsedMs}ms`,
          summary: `Final URL: ${resp.finalUrl} | Pinned IP: ${resp.finalPinnedIp} | Body Size: ${resp.body.length.toLocaleString()} bytes | Server: ${sanitizeUntrustedText(resp.headers["server"] ?? "undisclosed", 120)}.`,
          severity: resp.statusCode >= 500 ? "low" : "info",
          confidence: "confirmed",
          sensitivity: "public",
          attributes: {
            statusCode: resp.statusCode,
            contentType,
            bodyBytes: resp.body.length,
            elapsedMs: resp.elapsedMs,
            serverHeader: sanitizeUntrustedText(resp.headers["server"] ?? "", 120) || null,
          },
          sourceKey,
          observedAt: nowIso,
          queriedAt: nowIso,
          dedupKey: `web-03:${resp.finalUrl}`,
        });

        // DOM-11 / WEB-04: Security Headers Posture
        const presentSecHeaders: Record<string, string> = {};
        const missingSecHeaders: string[] = [];
        for (const h of SECURITY_HEADERS) {
          if (resp.headers[h]) {
            presentSecHeaders[h] = sanitizeUntrustedText(resp.headers[h], 512);
          } else {
            missingSecHeaders.push(h);
          }
        }
        const secFeature = context.targetType === "domain" ? "DOM-11" : "WEB-04";
        findings.push({
          providerId: this.id,
          module: context.targetType === "domain" ? "domain" : "web",
          featureCode: secFeature,
          category: "HTTP Security Headers",
          title: `Security Headers: ${Object.keys(presentSecHeaders).length}/${SECURITY_HEADERS.length} configured`,
          summary:
            missingSecHeaders.length === 0
              ? "All 7 core defensive HTTP security headers are present."
              : `Missing defensive headers: ${missingSecHeaders.join(", ")}.`,
          severity: missingSecHeaders.length >= 5 ? "low" : "info",
          confidence: "confirmed",
          sensitivity: "public",
          attributes: {
            present: presentSecHeaders,
            missing: missingSecHeaders,
          },
          sourceKey,
          observedAt: nowIso,
          queriedAt: nowIso,
          dedupKey: `${secFeature.toLowerCase()}:${resp.finalUrl}`,
        });

        // HTML Metadata & Passive Technology Analysis (DOM-10, DOM-13, WEB-10, WEB-11)
        if (contentType.toLowerCase().includes("html") && resp.body.length > 0) {
          const htmlStr = resp.body.toString("utf8");
          const $ = cheerio.load(htmlStr);
          const pageTitle = sanitizeUntrustedText($("title").first().text(), 300);
          const metaDesc = sanitizeUntrustedText(
            $('meta[name="description"]').attr("content") ??
              $('meta[property="og:description"]').attr("content") ??
              "",
            500
          );
          const canonicalHref = sanitizeUntrustedText(
            $('link[rel="canonical"]').attr("href") ?? "",
            500
          );

          const metaFeature = context.targetType === "domain" ? "DOM-13" : "WEB-10";
          findings.push({
            providerId: this.id,
            module: context.targetType === "domain" ? "domain" : "web",
            featureCode: metaFeature,
            category: "Public Page Metadata",
            title: pageTitle ? `Page Title: "${pageTitle}"` : "HTML document has no <title> element",
            summary: metaDesc
              ? `Description: ${metaDesc}`
              : "No meta description tag advertised on public HTML document.",
            severity: "info",
            confidence: "confirmed",
            sensitivity: "public",
            attributes: {
              title: pageTitle || null,
              description: metaDesc || null,
              canonicalLink: canonicalHref || null,
            },
            sourceKey,
            observedAt: nowIso,
            queriedAt: nowIso,
            dedupKey: `${metaFeature.toLowerCase()}:${resp.finalUrl}`,
          });

          const techs = detectPassiveTechnologies(resp.headers, htmlStr.slice(0, 65536), $);
          const techFeature = context.targetType === "domain" ? "DOM-10" : "WEB-11";
          findings.push({
            providerId: this.id,
            module: context.targetType === "domain" ? "domain" : "web",
            featureCode: techFeature,
            category: "Passive Technology Identification",
            title:
              techs.length > 0
                ? `Detected Public Stack: ${techs.join(", ")}`
                : "No explicit server/framework fingerprints advertised in public headers/meta",
            summary:
              techs.length > 0
                ? `Passively identified ${techs.length} technology indicator(s) from public HTTP headers and HTML metadata.`
                : "Target minimizes server banner and framework metadata exposure.",
            severity: "info",
            confidence: techs.length > 0 ? "high" : "medium",
            sensitivity: "public",
            attributes: { technologies: techs },
            sourceKey,
            observedAt: nowIso,
            queriedAt: nowIso,
            dedupKey: `${techFeature.toLowerCase()}:${resp.finalUrl}`,
          });
        }

        // ORG-07: Check RFC 9116 /.well-known/security.txt on domain targets
        if (context.targetType === "domain") {
          try {
            const secTxtUrl = `https://${domainName}/.well-known/security.txt`;
            const secResp = await httpFn(secTxtUrl, {
              method: "GET",
              maxRedirects: 2,
              maxBytes: 65_536,
              timeoutMs: 5_000,
              signal: context.signal,
            });
            const bodyTxt = secResp.body.toString("utf8");
            if (secResp.statusCode === 200 && /Contact:/i.test(bodyTxt)) {
              const contacts = Array.from(bodyTxt.matchAll(/^Contact:\s*(.+)$/gim)).map((m) =>
                sanitizeUntrustedText(m[1], 200)
              );
              findings.push({
                providerId: this.id,
                module: "organization",
                featureCode: "ORG-07",
                category: "Security Disclosure Policy (RFC 9116)",
                title: `Published security.txt disclosure policy found on ${domainName}`,
                summary: `Contact(s): ${contacts.slice(0, 3).join(", ") || "Present"}.`,
                severity: "info",
                confidence: "confirmed",
                sensitivity: "public",
                attributes: {
                  securityTxtUrl: secResp.finalUrl,
                  contacts,
                },
                sourceKey,
                observedAt: nowIso,
                queriedAt: nowIso,
                dedupKey: `org-07:${domainName}`,
              });
            }
          } catch {
            // Optional check; ignore absence or timeout
          }
        }

        return {
          providerId: this.id,
          providerName: this.name,
          status: "completed",
          findings,
          entities,
          relationships,
          sources,
          observedAt: nowIso,
          queriedAt: nowIso,
          durationMs: Date.now() - started,
          errors: [],
          confidence: "confirmed",
          sensitivity: "public",
        };
      } catch (err) {
        const isSsrf = err instanceof SsrfBlockedError;
        return {
          providerId: this.id,
          providerName: this.name,
          status: "failed",
          findings: [],
          entities: [],
          relationships: [],
          sources: [],
          observedAt: nowIso,
          queriedAt: nowIso,
          durationMs: Date.now() - started,
          errors: [
            {
              code: isSsrf ? err.code : "HTTP_INSPECT_FAILED",
              message: (err as Error).message,
            },
          ],
          confidence: "unverified",
          sensitivity: "public",
        };
      }
    },
  };
}

export const safeHttpProvider = createSafeHttpProvider();
