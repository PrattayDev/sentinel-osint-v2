import { sha256Hex } from "@/lib/auth/crypto";
import { sanitizeUntrustedText } from "@/lib/security/sanitize";
import { combineAbortSignals } from "@/lib/utils";
import { validateAndNormalizeIp } from "@/lib/providers/validators";
import type {
  ExtractedEntity,
  ExtractedRelationship,
  InvestigationContext,
  NormalizedFinding,
  OsintProvider,
  ProviderResult,
} from "@/lib/providers/types";

interface RipeNetworkInfoResponse {
  data?: {
    asns?: string[];
    prefix?: string;
  };
}

interface RipePrefixOverviewResponse {
  data?: {
    resource?: string;
    is_announced?: boolean;
    asns?: Array<{ asn: number; holder?: string }>;
    block?: { resource?: string; desc?: string; name?: string };
  };
}

export function createRipeStatAsnProvider(fetchImpl: typeof fetch = fetch): OsintProvider<string> {
  return {
    id: "ripestat-asn",
    name: "RIPEstat Global BGP & ASN Intelligence",
    category: "IP & Autonomous System Routing",
    supportedTypes: ["ip"],
    requiresApiKey: false,
    apiKeyEnvVars: [],
    freeTierAvailable: true,
    commercialNote: "RIPE NCC public API (max 8 concurrent requests per source IP).",
    dataSentDisclosure: "Sends public IP address to stat.ripe.net to query global BGP routing tables.",
    isExternalSubmission: true,

    isConfigured() {
      return true;
    },

    validateInput(input: unknown): string {
      if (typeof input !== "string" || !input.trim()) {
        throw new Error("Expected public IPv4 or IPv6 address");
      }
      return validateAndNormalizeIp(input).normalizedIp;
    },

    async execute(input: string, context: InvestigationContext): Promise<ProviderResult> {
      const started = Date.now();
      const nowIso = new Date().toISOString();

      try {
        const ip = validateAndNormalizeIp(input);
        const netUrl = `https://stat.ripe.net/data/network-info/data.json?resource=${encodeURIComponent(ip.normalizedIp)}&sourceapp=sentinel-osint`;
        const netRes = await fetchImpl(netUrl, {
          headers: { Accept: "application/json" },
          signal: combineAbortSignals(context.signal, 9_000),
        });

        if (netRes.status === 429) {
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
            errors: [{ code: "RIPESTAT_RATE_LIMIT", message: "RIPEstat returned HTTP 429." }],
            confidence: "unverified",
            sensitivity: "public",
          };
        }

        if (!netRes.ok) {
          throw new Error(`RIPEstat network-info failed (${netRes.status})`);
        }

        const netRaw = await netRes.text();
        const netJson = JSON.parse(netRaw) as RipeNetworkInfoResponse;
        const prefix = sanitizeUntrustedText(netJson.data?.prefix ?? "", 64);
        const rawAsns = (netJson.data?.asns ?? []).map((a) => String(a).replace(/^AS/i, ""));

        let holders: Array<{ asn: string; holder: string }> = rawAsns.map((a) => ({
          asn: `AS${a}`,
          holder: `AS${a}`,
        }));
        let isAnnounced = rawAsns.length > 0;
        let blockDesc: string | null = null;

        if (prefix) {
          const prefUrl = `https://stat.ripe.net/data/prefix-overview/data.json?resource=${encodeURIComponent(prefix)}&sourceapp=sentinel-osint`;
          const prefRes = await fetchImpl(prefUrl, {
            headers: { Accept: "application/json" },
            signal: combineAbortSignals(context.signal, 8_000),
          });
          if (prefRes.ok) {
            const prefJson = (await prefRes.json()) as RipePrefixOverviewResponse;
            isAnnounced = prefJson.data?.is_announced ?? isAnnounced;
            blockDesc = prefJson.data?.block?.desc
              ? sanitizeUntrustedText(prefJson.data.block.desc, 200)
              : null;
            if (prefJson.data?.asns && prefJson.data.asns.length > 0) {
              holders = prefJson.data.asns.map((entry) => ({
                asn: `AS${entry.asn}`,
                holder: sanitizeUntrustedText(entry.holder || `AS${entry.asn}`, 160),
              }));
            }
          }
        }

        const sourceKey = `ripestat:${ip.normalizedIp}`;
        const findings: NormalizedFinding[] = [];
        const entities: ExtractedEntity[] = [];
        const relationships: ExtractedRelationship[] = [];

        findings.push({
          providerId: this.id,
          module: "network",
          featureCode: "NET-03",
          category: "Autonomous System (ASN) & BGP Routing",
          title:
            holders.length > 0
              ? `Originating ASN: ${holders.map((h) => `${h.asn} (${h.holder})`).join(", ")}`
              : `No active BGP origin ASN observed for ${ip.normalizedIp}`,
          summary: `Routed BGP Prefix: ${prefix || "Unannounced"} | Announced in global RIS tables: ${isAnnounced ? "Yes" : "No"}${blockDesc ? ` | Registry Block: ${blockDesc}` : ""}.`,
          severity: "info",
          confidence: "confirmed",
          sensitivity: "public",
          attributes: {
            ip: ip.normalizedIp,
            routedPrefix: prefix || null,
            isAnnounced,
            asns: holders,
            registryBlockDescription: blockDesc,
          },
          sourceKey,
          observedAt: nowIso,
          queriedAt: nowIso,
          dedupKey: `net-03:${ip.normalizedIp}`,
        });

        for (const h of holders) {
          entities.push({
            entityType: "asn",
            canonicalValue: h.asn,
            label: `${h.asn} (${h.holder})`,
            confidence: "confirmed",
            attributes: { holder: h.holder, prefix },
          });
          relationships.push({
            sourceType: "ip",
            sourceValue: ip.normalizedIp,
            targetType: "asn",
            targetValue: h.asn,
            relationshipType: "belongs_to_asn",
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
              sourceName: "RIPE NCC RIPEstat Data API",
              sourceUrl: netUrl,
              sourceType: "api_response",
              queriedAt: nowIso,
              observedAt: nowIso,
              citationLabel: `RIPEstat RIS routing data for ${ip.normalizedIp}`,
              contentHash: sha256Hex(netRaw),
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
          errors: [{ code: "RIPESTAT_ERROR", message: (err as Error).message }],
          confidence: "unverified",
          sensitivity: "public",
        };
      }
    },
  };
}

export const ripeStatAsnProvider = createRipeStatAsnProvider();
