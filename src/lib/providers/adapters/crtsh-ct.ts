import { sha256Hex } from "@/lib/auth/crypto";
import { sanitizeUntrustedText } from "@/lib/security/sanitize";
import { combineAbortSignals } from "@/lib/utils";
import { validateAndNormalizeDomain } from "@/lib/providers/validators";
import type {
  ExtractedEntity,
  ExtractedRelationship,
  InvestigationContext,
  NormalizedFinding,
  OsintProvider,
  ProviderResult,
} from "@/lib/providers/types";

interface CrtShEntry {
  id?: number;
  issuer_ca_id?: number;
  issuer_name?: string;
  common_name?: string;
  name_value?: string;
  entry_timestamp?: string;
  not_before?: string;
  not_after?: string;
  serial_number?: string;
}

export function createCrtShProvider(fetchImpl: typeof fetch = fetch): OsintProvider<string> {
  return {
    id: "crtsh-ct",
    name: "Certificate Transparency Logs (crt.sh)",
    category: "Passive Subdomain & Certificate Intelligence",
    supportedTypes: ["domain"],
    requiresApiKey: false,
    apiKeyEnvVars: [],
    freeTierAvailable: true,
    commercialNote: "Public Sectigo crt.sh Certificate Transparency index (subject to upstream load).",
    dataSentDisclosure: "Queries public Certificate Transparency logs at crt.sh without contacting the target domain.",
    isExternalSubmission: true,

    isConfigured() {
      return true;
    },

    validateInput(input: unknown): string {
      if (typeof input !== "string" || !input.trim()) {
        throw new Error("Expected domain name");
      }
      return validateAndNormalizeDomain(input).asciiDomain;
    },

    async execute(input: string, context: InvestigationContext): Promise<ProviderResult> {
      const started = Date.now();
      const nowIso = new Date().toISOString();

      try {
        const domain = validateAndNormalizeDomain(input).asciiDomain;
        const url = `https://crt.sh/?q=${encodeURIComponent(domain)}&output=json`;
        const res = await fetchImpl(url, {
          headers: { Accept: "application/json" },
          signal: combineAbortSignals(context.signal, 12_000),
        });

        if (res.status === 429) {
          return {
            providerId: this.id,
            providerName: this.name,
            status: "rate_limited",
            findings: [],
            entities: [],
            relationships: [],
            sources: [],
            observedAt: nowIso,
            queriedAt: nowIso,
            durationMs: Date.now() - started,
            errors: [{ code: "CRTSH_RATE_LIMITED", message: "crt.sh returned HTTP 429." }],
            confidence: "unverified",
            sensitivity: "public",
          };
        }

        if (!res.ok) {
          throw new Error(`crt.sh returned HTTP ${res.status}`);
        }

        const rawText = await res.text();
        const trimmed = rawText.trim();
        const parsedJson = trimmed ? JSON.parse(trimmed) : [];
        const entries = (Array.isArray(parsedJson) ? (parsedJson as CrtShEntry[]) : []).slice(0, 300);

        const subdomains = new Set<string>();
        const relatedDomains = new Set<string>();
        const issuers = new Set<string>();

        for (const item of entries) {
          if (item.issuer_name) {
            const cnMatch = item.issuer_name.match(/O=([^,]+)/i) ?? item.issuer_name.match(/CN=([^,]+)/i);
            issuers.add(sanitizeUntrustedText(cnMatch ? cnMatch[1] : item.issuer_name, 120));
          }
          const rawNames = (item.name_value ?? "").split(/\r?\n/);
          for (const rawName of rawNames) {
            const cleaned = rawName.trim().toLowerCase().replace(/^\*\./, "");
            if (!cleaned || cleaned.includes(" ") || !cleaned.includes(".")) continue;
            if (cleaned === domain || cleaned.endsWith(`.${domain}`)) {
              if (cleaned !== domain) subdomains.add(cleaned);
            } else {
              relatedDomains.add(cleaned);
            }
          }
        }

        const sourceKey = `crtsh:${domain}`;
        const subdomainList = Array.from(subdomains).sort().slice(0, 100);
        const relatedList = Array.from(relatedDomains).sort().slice(0, 50);
        const issuerList = Array.from(issuers).slice(0, 20);

        const findings: NormalizedFinding[] = [
          {
            providerId: this.id,
            module: "domain",
            featureCode: "DOM-06",
            category: "Certificate Transparency Research",
            title: `CT Logs: ${entries.length} logged certificate record(s) for ${domain}`,
            summary:
              entries.length > 0
                ? `Observed ${entries.length} public CT log entries across ${issuerList.length} issuing CA(s): ${issuerList.slice(0, 5).join(", ")}.`
                : `Zero public Certificate Transparency entries returned for ${domain}.`,
            severity: "info",
            confidence: "confirmed",
            sensitivity: "public",
            attributes: {
              domain,
              certificateCount: entries.length,
              issuers: issuerList,
              recentCertificates: entries.slice(0, 10).map((e) => ({
                id: e.id,
                commonName: sanitizeUntrustedText(e.common_name ?? "", 253),
                notBefore: e.not_before,
                notAfter: e.not_after,
                issuer: sanitizeUntrustedText(e.issuer_name ?? "", 160),
              })),
            },
            sourceKey,
            observedAt: entries[0]?.entry_timestamp ?? nowIso,
            queriedAt: nowIso,
            dedupKey: `dom-06:${domain}`,
          },
          {
            providerId: this.id,
            module: "domain",
            featureCode: "DOM-07",
            category: "Passive Subdomain Discovery",
            title: `Passively discovered ${subdomainList.length} subdomain(s) in CT logs`,
            summary:
              subdomainList.length > 0
                ? `Sample subdomains: ${subdomainList.slice(0, 10).join(", ")}${subdomainList.length > 10 ? ` (+${subdomainList.length - 10} more)` : ""}. Zero active brute-force requests sent.`
                : `No additional subdomains observed in public CT SAN entries for ${domain}.`,
            severity: "info",
            confidence: "confirmed",
            sensitivity: "public",
            attributes: {
              domain,
              subdomainCount: subdomainList.length,
              subdomains: subdomainList,
            },
            sourceKey,
            observedAt: nowIso,
            queriedAt: nowIso,
            dedupKey: `dom-07:${domain}`,
          },
        ];

        const entities: ExtractedEntity[] = [];
        const relationships: ExtractedRelationship[] = [];

        for (const sub of subdomainList.slice(0, 20)) {
          entities.push({
            entityType: "domain",
            canonicalValue: sub,
            label: sub,
            confidence: "confirmed",
            attributes: { discoveryMethod: "passive_ct" },
          });
          relationships.push({
            sourceType: "domain",
            sourceValue: sub,
            targetType: "domain",
            targetValue: domain,
            relationshipType: "subdomain_of",
            confidence: "confirmed",
            sourceKey,
            observedAt: nowIso,
          });
        }

        if (relatedList.length > 0) {
          findings.push({
            providerId: this.id,
            module: "domain",
            featureCode: "DOM-14",
            category: "Related Domain Evidence (Shared SANs)",
            title: `${relatedList.length} co-hosted / shared-certificate domain(s) observed`,
            summary: `Domains sharing X.509 Subject Alternative Names with ${domain}: ${relatedList.slice(0, 8).join(", ")}. Shared CDN/multi-tenant certificates do not necessarily imply common ownership.`,
            severity: "info",
            confidence: "medium",
            sensitivity: "public",
            attributes: { relatedDomains: relatedList },
            sourceKey,
            observedAt: nowIso,
            queriedAt: nowIso,
            dedupKey: `dom-14:${domain}`,
          });

          for (const rel of relatedList.slice(0, 10)) {
            entities.push({
              entityType: "domain",
              canonicalValue: rel,
              label: rel,
              confidence: "medium",
            });
            relationships.push({
              sourceType: "domain",
              sourceValue: domain,
              targetType: "domain",
              targetValue: rel,
              relationshipType: "co_listed_in_ct_certificate",
              confidence: "medium",
              sourceKey,
              observedAt: nowIso,
            });
          }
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
              sourceName: "crt.sh Certificate Transparency Search",
              sourceUrl: url,
              sourceType: "ct_log",
              queriedAt: nowIso,
              observedAt: entries[0]?.entry_timestamp ?? nowIso,
              citationLabel: `crt.sh CT log query for ${domain}`,
              contentHash: sha256Hex(rawText),
            },
          ],
          observedAt: entries[0]?.entry_timestamp ?? nowIso,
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
          errors: [{ code: "CRTSH_FAILED", message: (err as Error).message }],
          confidence: "unverified",
          sensitivity: "public",
        };
      }
    },
  };
}

export const crtShProvider = createCrtShProvider();
