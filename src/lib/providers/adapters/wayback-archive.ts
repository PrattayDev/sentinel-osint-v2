import { sha256Hex } from "@/lib/auth/crypto";
import { sanitizeUntrustedText } from "@/lib/security/sanitize";
import { combineAbortSignals, toSafeIsoTimestamp } from "@/lib/utils";
import { validateAndNormalizeDomain, validateAndNormalizeUrl } from "@/lib/providers/validators";
import type {
  InvestigationContext,
  NormalizedFinding,
  OsintProvider,
  ProviderResult,
} from "@/lib/providers/types";

interface WaybackAvailResponse {
  archived_snapshots?: {
    closest?: {
      available?: boolean;
      url?: string;
      timestamp?: string;
      status?: string;
    };
  };
}

function formatWaybackTs(ts?: string): string {
  if (!ts || !/^\d{8,14}$/.test(ts)) return new Date().toISOString();
  const y = ts.slice(0, 4);
  const m = ts.slice(4, 6);
  const d = ts.slice(6, 8);
  const hh = ts.slice(8, 10) || "00";
  const mm = ts.slice(10, 12) || "00";
  const ss = ts.slice(12, 14) || "00";
  return toSafeIsoTimestamp(`${y}-${m}-${d}T${hh}:${mm}:${ss}Z`);
}

export function createWaybackArchiveProvider(fetchImpl: typeof fetch = fetch): OsintProvider<string> {
  return {
    id: "wayback-archive",
    name: "Internet Archive Wayback & CDX Historical Intelligence",
    category: "Historical & Archive Intelligence",
    supportedTypes: ["url", "domain"],
    requiresApiKey: false,
    apiKeyEnvVars: [],
    freeTierAvailable: true,
    commercialNote: "Official Internet Archive Availability & CDX JSON APIs.",
    dataSentDisclosure: "Queries archive.org and web.archive.org for historical public captures.",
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
        const lookupTarget =
          context.targetType === "url"
            ? validateAndNormalizeUrl(input).normalizedUrl
            : `https://${validateAndNormalizeDomain(input).asciiDomain}`;

        const availUrl = `https://archive.org/wayback/available?url=${encodeURIComponent(lookupTarget)}`;
        const cdxUrl = `https://web.archive.org/cdx/search/cdx?url=${encodeURIComponent(lookupTarget)}&output=json&limit=25&collapse=timestamp:6&fl=timestamp,original,mimetype,statuscode`;

        const [availRes, cdxRes] = await Promise.allSettled([
          fetchImpl(availUrl, {
            headers: { Accept: "application/json" },
            signal: combineAbortSignals(context.signal, 9_000),
          }),
          fetchImpl(cdxUrl, {
            headers: { Accept: "application/json" },
            signal: combineAbortSignals(context.signal, 9_000),
          }),
        ]);

        const findings: NormalizedFinding[] = [];
        const sourceKey = `wayback:${lookupTarget}`;
        let rawDigestInput = "";

        if (availRes.status === "fulfilled" && availRes.value.ok) {
          const availText = await availRes.value.text();
          rawDigestInput += availText;
          const availJson = JSON.parse(availText) as WaybackAvailResponse;
          const closest = availJson.archived_snapshots?.closest;

          findings.push({
            providerId: this.id,
            module: context.targetType === "url" ? "web" : "search",
            featureCode: context.targetType === "url" ? "WEB-09" : "SRCH-04",
            category: "Wayback Availability & Snapshot",
            title: closest?.available
              ? `Archived snapshot available (${formatWaybackTs(closest.timestamp)})`
              : `No Wayback Machine snapshot indexed for ${lookupTarget}`,
            summary: closest?.available
              ? `Most recent capture (${formatWaybackTs(closest.timestamp)}, HTTP ${closest.status ?? "200"}): ${closest.url}`
              : `Internet Archive Availability API reported zero archived snapshots for ${lookupTarget}.`,
            severity: "info",
            confidence: "confirmed",
            sensitivity: "public",
            attributes: {
              available: Boolean(closest?.available),
              snapshotUrl: closest?.url ? sanitizeUntrustedText(closest.url, 512) : null,
              captureTimestamp: closest?.timestamp ? formatWaybackTs(closest.timestamp) : null,
              statusCode: closest?.status ?? null,
            },
            sourceKey,
            observedAt: closest?.timestamp ? formatWaybackTs(closest.timestamp) : nowIso,
            queriedAt: nowIso,
            dedupKey: `wayback-avail:${lookupTarget}`,
          });
        }

        if (cdxRes.status === "fulfilled" && cdxRes.value.ok) {
          const cdxText = await cdxRes.value.text();
          rawDigestInput += cdxText;
          const rows = JSON.parse(cdxText) as string[][];
          // First row is header ["timestamp","original","mimetype","statuscode"]
          const captures = rows.slice(1).map((r) => ({
            timestamp: formatWaybackTs(r[0]),
            original: sanitizeUntrustedText(r[1] ?? "", 400),
            mimeType: sanitizeUntrustedText(r[2] ?? "", 100),
            statusCode: sanitizeUntrustedText(r[3] ?? "", 16),
          }));

          findings.push({
            providerId: this.id,
            module: "search",
            featureCode: "SRCH-05",
            category: "Historical URL Capture Timeline (CDX)",
            title: `CDX Historical Index: ${captures.length} monthly-collapsed capture(s)`,
            summary:
              captures.length > 0
                ? `Spanning ${captures[0].timestamp} to ${captures[captures.length - 1].timestamp}.`
                : `Zero CDX historical rows returned for ${lookupTarget}.`,
            severity: "info",
            confidence: "confirmed",
            sensitivity: "public",
            attributes: {
              captureCount: captures.length,
              earliestCapture: captures[0]?.timestamp ?? null,
              latestCapture: captures[captures.length - 1]?.timestamp ?? null,
              captures,
            },
            sourceKey,
            observedAt: captures[captures.length - 1]?.timestamp ?? nowIso,
            queriedAt: nowIso,
            dedupKey: `wayback-cdx:${lookupTarget}`,
          });
        }

        if (findings.length === 0) {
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
            errors: [{ code: "WAYBACK_UNAVAILABLE", message: "Internet Archive endpoints failed or timed out." }],
            confidence: "unverified",
            sensitivity: "public",
          };
        }

        return {
          providerId: this.id,
          providerName: this.name,
          status: "completed",
          findings,
          entities: [],
          relationships: [],
          sources: [
            {
              key: sourceKey,
              providerId: this.id,
              sourceName: "Internet Archive Wayback & CDX API",
              sourceUrl: availUrl,
              sourceType: "archive_snapshot",
              queriedAt: nowIso,
              observedAt: nowIso,
              citationLabel: `Wayback Machine & CDX query for ${lookupTarget}`,
              contentHash: sha256Hex(rawDigestInput),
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
          errors: [{ code: "WAYBACK_ERROR", message: (err as Error).message }],
          confidence: "unverified",
          sensitivity: "public",
        };
      }
    },
  };
}

export const waybackArchiveProvider = createWaybackArchiveProvider();
