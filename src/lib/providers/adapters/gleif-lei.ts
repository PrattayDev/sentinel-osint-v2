import { sha256Hex } from "@/lib/auth/crypto";
import { sanitizeUntrustedText } from "@/lib/security/sanitize";
import { combineAbortSignals } from "@/lib/utils";
import { validateAndNormalizeOrganization } from "@/lib/providers/validators";
import type {
  ExtractedEntity,
  ExtractedRelationship,
  InvestigationContext,
  NormalizedFinding,
  OsintProvider,
  ProviderResult,
} from "@/lib/providers/types";

interface GleifLeiRecord {
  id: string;
  attributes?: {
    lei?: string;
    entity?: {
      legalName?: { name?: string };
      jurisdiction?: string;
      status?: string;
      legalAddress?: { city?: string; country?: string };
    };
    registration?: {
      initialRegistrationDate?: string;
      status?: string;
    };
  };
}

export function createGleifLeiProvider(fetchImpl: typeof fetch = fetch): OsintProvider<string> {
  return {
    id: "gleif-lei",
    name: "GLEIF Global Legal Entity Identifier Registry",
    category: "Organization & Corporate Registry Intelligence",
    supportedTypes: ["organization"],
    requiresApiKey: false,
    apiKeyEnvVars: [],
    freeTierAvailable: true,
    commercialNote: "Official Global Legal Entity Identifier Foundation (GLEIF) open public API v1.",
    dataSentDisclosure: "Queries api.gleif.org for public corporate Legal Entity Identifier (LEI) registration and subsidiary records.",
    isExternalSubmission: true,

    isConfigured() {
      return true;
    },

    validateInput(input: unknown): string {
      if (typeof input !== "string" || !input.trim()) {
        throw new Error("Expected organization legal name");
      }
      return validateAndNormalizeOrganization(input);
    },

    async execute(input: string, context: InvestigationContext): Promise<ProviderResult> {
      const started = Date.now();
      const nowIso = new Date().toISOString();

      try {
        const orgQuery = validateAndNormalizeOrganization(input);
        const url = `https://api.gleif.org/api/v1/lei-records?filter[entity.legalName]=${encodeURIComponent(orgQuery)}&page[number]=1&page[size]=5`;
        const res = await fetchImpl(url, {
          headers: { Accept: "application/vnd.api+json" },
          signal: combineAbortSignals(context.signal, 9_000),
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
            errors: [{ code: "GLEIF_RATE_LIMIT", message: "GLEIF API returned HTTP 429." }],
            confidence: "unverified",
            sensitivity: "public",
          };
        }

        if (!res.ok) {
          throw new Error(`GLEIF API returned HTTP ${res.status}`);
        }

        const rawText = await res.text();
        const parsed = JSON.parse(rawText) as { data?: GleifLeiRecord[] };
        const records = parsed.data ?? [];
        const sourceKey = `gleif:${orgQuery.toLowerCase()}`;

        const findings: NormalizedFinding[] = [];
        const entities: ExtractedEntity[] = [];
        const relationships: ExtractedRelationship[] = [];

        findings.push({
          providerId: this.id,
          module: "organization",
          featureCode: "ORG-03",
          category: "Public Business Registry (GLEIF LEI)",
          title:
            records.length > 0
              ? `Found ${records.length} GLEIF Legal Entity Identifier record(s) matching '${orgQuery}'`
              : `No GLEIF LEI registration matched '${orgQuery}'`,
          summary:
            records.length > 0
              ? records
                  .map(
                    (r) =>
                      `${sanitizeUntrustedText(r.attributes?.entity?.legalName?.name ?? r.id, 120)} [LEI: ${r.id}, Jurisdiction: ${r.attributes?.entity?.jurisdiction ?? "N/A"}, Status: ${r.attributes?.entity?.status ?? "N/A"}]`
                  )
                  .join(" | ")
              : "Entity may not hold a financial/corporate LEI registration or may be registered under a different legal suffix.",
          severity: "info",
          confidence: records.length > 0 ? "confirmed" : "medium",
          sensitivity: "public",
          attributes: {
            query: orgQuery,
            records: records.map((r) => ({
              lei: r.id,
              legalName: sanitizeUntrustedText(r.attributes?.entity?.legalName?.name ?? "", 160),
              jurisdiction: r.attributes?.entity?.jurisdiction ?? null,
              entityStatus: r.attributes?.entity?.status ?? null,
              registrationStatus: r.attributes?.registration?.status ?? null,
              initialRegistrationDate: r.attributes?.registration?.initialRegistrationDate ?? null,
              city: sanitizeUntrustedText(r.attributes?.entity?.legalAddress?.city ?? "", 100),
              country: r.attributes?.entity?.legalAddress?.country ?? null,
            })),
          },
          sourceKey,
          observedAt: nowIso,
          queriedAt: nowIso,
          dedupKey: `org-03:${orgQuery.toLowerCase()}`,
        });

        // ORG-06: Query direct children (publicly documented subsidiaries) for primary matched LEI
        if (records.length > 0) {
          const primary = records[0];
          const primaryName = sanitizeUntrustedText(
            primary.attributes?.entity?.legalName?.name ?? orgQuery,
            160
          );
          entities.push({
            entityType: "organization",
            canonicalValue: primaryName,
            label: `${primaryName} (LEI: ${primary.id})`,
            confidence: "confirmed",
            attributes: { lei: primary.id, jurisdiction: primary.attributes?.entity?.jurisdiction },
          });

          try {
            const subUrl = `https://api.gleif.org/api/v1/lei-records/${encodeURIComponent(primary.id)}/direct-children?page[size]=10`;
            const subRes = await fetchImpl(subUrl, {
              headers: { Accept: "application/vnd.api+json" },
              signal: combineAbortSignals(context.signal, 7_000),
            });
            if (subRes.ok) {
              const subJson = (await subRes.json()) as { data?: GleifLeiRecord[] };
              const children = subJson.data ?? [];
              if (children.length > 0) {
                findings.push({
                  providerId: this.id,
                  module: "organization",
                  featureCode: "ORG-06",
                  category: "Publicly Documented Subsidiaries",
                  title: `${children.length} direct subsidiary entity record(s) filed under LEI ${primary.id}`,
                  summary: children
                    .map((c) => `${sanitizeUntrustedText(c.attributes?.entity?.legalName?.name ?? c.id, 120)} (${c.attributes?.entity?.jurisdiction ?? "N/A"})`)
                    .join(", "),
                  severity: "info",
                  confidence: "confirmed",
                  sensitivity: "public",
                  attributes: {
                    parentLei: primary.id,
                    subsidiaries: children.map((c) => ({
                      lei: c.id,
                      legalName: sanitizeUntrustedText(c.attributes?.entity?.legalName?.name ?? "", 160),
                      jurisdiction: c.attributes?.entity?.jurisdiction ?? null,
                    })),
                  },
                  sourceKey,
                  observedAt: nowIso,
                  queriedAt: nowIso,
                  dedupKey: `org-06:${primary.id}`,
                });

                for (const child of children) {
                  const childName = sanitizeUntrustedText(
                    child.attributes?.entity?.legalName?.name ?? child.id,
                    160
                  );
                  entities.push({
                    entityType: "organization",
                    canonicalValue: childName,
                    label: childName,
                    confidence: "confirmed",
                    attributes: { lei: child.id },
                  });
                  relationships.push({
                    sourceType: "organization",
                    sourceValue: primaryName,
                    targetType: "organization",
                    targetValue: childName,
                    relationshipType: "has_documented_subsidiary",
                    confidence: "confirmed",
                    sourceKey,
                    observedAt: nowIso,
                  });
                }
              }
            }
          } catch {
            // Optional subsidiary lookup; ignore transient failure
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
              sourceName: "GLEIF Open LEI API v1",
              sourceUrl: url,
              sourceType: "api_response",
              queriedAt: nowIso,
              observedAt: nowIso,
              citationLabel: `GLEIF LEI Registry search for '${orgQuery}'`,
              contentHash: sha256Hex(rawText),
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
          errors: [{ code: "GLEIF_ERROR", message: (err as Error).message }],
          confidence: "unverified",
          sensitivity: "public",
        };
      }
    },
  };
}

export const gleifLeiProvider = createGleifLeiProvider();
