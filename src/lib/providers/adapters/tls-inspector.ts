import { sha256Hex } from "@/lib/auth/crypto";
import { sanitizeUntrustedText } from "@/lib/security/sanitize";
import { safeTlsInspect, type SafeTlsCertificateInfo } from "@/lib/security/ssrf-guard";
import { validateAndNormalizeDomain, validateAndNormalizeUrl } from "@/lib/providers/validators";
import type {
  ExtractedEntity,
  ExtractedRelationship,
  InvestigationContext,
  NormalizedFinding,
  OsintProvider,
  ProviderResult,
} from "@/lib/providers/types";

export function createTlsInspectorProvider(
  inspectFn: (hostOrUrl: string, timeoutMs?: number) => Promise<SafeTlsCertificateInfo> = safeTlsInspect
): OsintProvider<string> {
  return {
    id: "tls-inspector",
    name: "X.509 SSL/TLS Handshake Inspector (SSRF-Pinned)",
    category: "Certificate & Transport Security",
    supportedTypes: ["domain", "url"],
    requiresApiKey: false,
    apiKeyEnvVars: [],
    freeTierAvailable: true,
    commercialNote: "Direct SSRF-guarded X.509 handshake inspection.",
    dataSentDisclosure: "Performs a standard TLS client handshake to target port 443 (if public & routable).",
    isExternalSubmission: true,

    isConfigured() {
      return true;
    },

    validateInput(input: unknown): string {
      if (typeof input !== "string" || !input.trim()) {
        throw new Error("Expected domain or https:// URL");
      }
      return input.trim();
    },

    async execute(input: string, context: InvestigationContext): Promise<ProviderResult> {
      const started = Date.now();
      const nowIso = new Date().toISOString();

      try {
        let targetForTls: string;
        let parentDomain: string | null = null;
        if (context.targetType === "url") {
          const u = validateAndNormalizeUrl(input);
          if (u.protocol !== "https:") {
            return {
              providerId: this.id,
              providerName: this.name,
              status: "unsupported",
              findings: [
                {
                  providerId: this.id,
                  module: "web",
                  featureCode: "WEB-05",
                  category: "TLS Transport Security",
                  title: "Target URL uses unencrypted HTTP (no TLS)",
                  summary: `URL '${u.normalizedUrl}' uses plaintext http:// transport.`,
                  severity: "medium",
                  confidence: "confirmed",
                  sensitivity: "public",
                  attributes: { protocol: u.protocol, encrypted: false },
                  observedAt: nowIso,
                  queriedAt: nowIso,
                  dedupKey: `web-05-http:${u.normalizedUrl}`,
                },
              ],
              entities: [],
              relationships: [],
              sources: [],
              observedAt: nowIso,
              queriedAt: nowIso,
              durationMs: Date.now() - started,
              errors: [],
              confidence: "confirmed",
              sensitivity: "public",
            };
          }
          targetForTls = u.normalizedUrl;
          parentDomain = u.hostname;
        } else {
          const d = validateAndNormalizeDomain(input);
          targetForTls = `https://${d.asciiDomain}`;
          parentDomain = d.asciiDomain;
        }

        const cert = await inspectFn(targetForTls, 8_000);
        const issuerOrg = sanitizeUntrustedText(
          Array.isArray(cert.issuer.O) ? cert.issuer.O[0] : cert.issuer.O ?? cert.issuer.CN ?? "Unknown CA",
          160
        );
        const subjectCn = sanitizeUntrustedText(
          Array.isArray(cert.subject.CN) ? cert.subject.CN[0] : cert.subject.CN ?? cert.hostname,
          253
        );
        const sourceKey = `tls:${cert.hostname}:${cert.fingerprint256}`;

        const severity =
          cert.isExpired || !cert.authorized
            ? "high"
            : cert.daysRemaining < 14
              ? "medium"
              : "info";

        const featureCode = context.targetType === "url" ? "WEB-05" : "DOM-05";
        const moduleName = context.targetType === "url" ? "web" : "domain";

        const findings: NormalizedFinding[] = [
          {
            providerId: this.id,
            module: moduleName,
            featureCode,
            category: "SSL/TLS Certificate Analysis",
            title: `TLS Certificate (${subjectCn}) issued by ${issuerOrg}`,
            summary: `Protocol: ${cert.protocol ?? "TLS"} (${cert.cipherName ?? "unknown cipher"}) | Valid: ${cert.validFrom} -> ${cert.validTo} (${cert.daysRemaining}d remaining) | Chain Trusted: ${cert.authorized ? "Yes" : `No (${cert.authorizationError ?? "untrusted"})`}.`,
            severity,
            confidence: "confirmed",
            sensitivity: "public",
            attributes: {
              hostname: cert.hostname,
              pinnedIp: cert.pinnedIp,
              protocol: cert.protocol,
              cipher: cert.cipherName,
              subjectCommonName: subjectCn,
              issuerOrganization: issuerOrg,
              validFrom: cert.validFrom,
              validTo: cert.validTo,
              daysRemaining: cert.daysRemaining,
              isExpired: cert.isExpired,
              authorized: cert.authorized,
              authorizationError: cert.authorizationError ?? null,
              serialNumber: cert.serialNumber,
              fingerprint256: cert.fingerprint256,
              subjectAltNames: cert.subjectAltNames.slice(0, 100),
            },
            sourceKey,
            observedAt: nowIso,
            queriedAt: nowIso,
            dedupKey: `${featureCode.toLowerCase()}:${cert.hostname}:${cert.fingerprint256}`,
          },
        ];

        const entities: ExtractedEntity[] = [
          {
            entityType: "certificate",
            canonicalValue: cert.fingerprint256 || `${cert.hostname}:${cert.serialNumber}`,
            label: `Cert: ${subjectCn} (${issuerOrg})`,
            confidence: "confirmed",
            attributes: {
              issuer: issuerOrg,
              validTo: cert.validTo,
              serialNumber: cert.serialNumber,
            },
          },
        ];

        const relationships: ExtractedRelationship[] = [];
        if (parentDomain && cert.fingerprint256) {
          relationships.push({
            sourceType: "domain",
            sourceValue: parentDomain,
            targetType: "certificate",
            targetValue: cert.fingerprint256,
            relationshipType: "presents_certificate",
            confidence: "confirmed",
            sourceKey,
            observedAt: nowIso,
          });
        }

        return {
          providerId: this.id,
          providerName: this.name,
          status: "completed",
          findings,
          entities,
          relationships,
          sources: [
            {
              key: sourceKey,
              providerId: this.id,
              sourceName: `Live TLS Handshake (${cert.hostname}:${cert.port})`,
              sourceUrl: `https://${cert.hostname}`,
              sourceType: "tls_handshake",
              queriedAt: nowIso,
              observedAt: nowIso,
              citationLabel: `X.509 SHA-256 ${cert.fingerprint256}`,
              contentHash: sha256Hex(JSON.stringify(cert)),
            },
          ],
          observedAt: nowIso,
          queriedAt: nowIso,
          durationMs: Date.now() - started,
          errors: [],
          confidence: "confirmed",
          sensitivity: "public",
        };
      } catch (err) {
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
          errors: [{ code: "TLS_HANDSHAKE_FAILED", message: (err as Error).message }],
          confidence: "unverified",
          sensitivity: "public",
        };
      }
    },
  };
}

export const tlsInspectorProvider = createTlsInspectorProvider();
