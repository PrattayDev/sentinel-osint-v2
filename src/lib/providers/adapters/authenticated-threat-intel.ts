import { getEnv } from "@/lib/config/env";
import { sha256Hex } from "@/lib/auth/crypto";
import { combineAbortSignals } from "@/lib/utils";
import {
  canonicalizeUrlForDedup,
  sanitizeExternalHref,
  sanitizeUntrustedText,
} from "@/lib/security/sanitize";
import {
  validateAndNormalizeDomain,
  validateAndNormalizeEmail,
  validateAndNormalizeHash,
  validateAndNormalizeIp,
  validateAndNormalizeUrl,
} from "@/lib/providers/validators";
import type {
  InvestigationContext,
  NormalizedFinding,
  OsintProvider,
  ProviderResult,
} from "@/lib/providers/types";

function makeNotConfiguredResult(
  providerId: string,
  providerName: string,
  envVars: string[],
  nowIso: string
): ProviderResult {
  return {
    providerId,
    providerName,
    status: "not_configured",
    findings: [],
    entities: [],
    relationships: [],
    sources: [],
    observedAt: nowIso,
    queriedAt: nowIso,
    durationMs: 0,
    errors: [
      {
        code: "NOT_CONFIGURED",
        message: `Provider requires server environment variable(s): ${envVars.join(", ")}.`,
      },
    ],
    confidence: "unverified",
    sensitivity: "public",
  };
}

function makeRateLimitedResult(
  providerId: string,
  providerName: string,
  started: number,
  nowIso: string,
  res: Response
): ProviderResult {
  const remainingHeader = res.headers.get("x-ratelimit-remaining");
  const parsedRemaining = remainingHeader ? Number(remainingHeader) : 0;
  return {
    providerId,
    providerName,
    status: "rate_limited",
    findings: [],
    entities: [],
    relationships: [],
    sources: [],
    observedAt: nowIso,
    queriedAt: nowIso,
    durationMs: Date.now() - started,
    rateLimit: {
      remaining: Number.isFinite(parsedRemaining) ? Math.max(0, Math.trunc(parsedRemaining)) : 0,
    },
    errors: [
      {
        code: "RATE_LIMITED",
        message: `${providerName} returned HTTP 429 rate limit exceeded.`,
        retryable: true,
      },
    ],
    confidence: "unverified",
    sensitivity: "public",
  };
}

// -----------------------------------------------------------------------------
// 1. VIRUSTOTAL API v3 (THR-01, THR-02, THR-03, DOM-09, WEB-06)
// -----------------------------------------------------------------------------
export function createVirusTotalProvider(fetchImpl: typeof fetch = fetch): OsintProvider<string> {
  return {
    id: "virustotal",
    name: "VirusTotal Threat Intelligence API v3",
    category: "Threat & Reputation Intelligence",
    supportedTypes: ["hash", "url", "domain", "ip"],
    requiresApiKey: true,
    apiKeyEnvVars: ["VIRUSTOTAL_API_KEY"],
    freeTierAvailable: true,
    commercialNote: "Free public tier (500 req/day, 4 req/min) is strictly non-commercial. Commercial use requires VT Enterprise.",
    dataSentDisclosure: "Sends file hash, URL identifier, domain, or public IP to www.virustotal.com.",
    isExternalSubmission: true,

    isConfigured() {
      return Boolean(getEnv().VIRUSTOTAL_API_KEY?.trim());
    },

    validateInput(input: unknown): string {
      if (typeof input !== "string" || !input.trim()) throw new Error("Expected indicator string");
      return input.trim();
    },

    async execute(input: string, context: InvestigationContext): Promise<ProviderResult> {
      const started = Date.now();
      const nowIso = new Date().toISOString();
      const apiKey = getEnv().VIRUSTOTAL_API_KEY?.trim();
      if (!apiKey) {
        return makeNotConfiguredResult(this.id, this.name, this.apiKeyEnvVars, nowIso);
      }

      try {
        let endpoint = "";
        let featureCode = "THR-01";
        let moduleName: NormalizedFinding["module"] = "threat";

        if (context.targetType === "hash") {
          const h = validateAndNormalizeHash(input);
          endpoint = `https://www.virustotal.com/api/v3/files/${encodeURIComponent(h.normalizedHash)}`;
          featureCode = "THR-01";
        } else if (context.targetType === "url") {
          const u = validateAndNormalizeUrl(input);
          const urlId = Buffer.from(u.normalizedUrl, "utf8").toString("base64url").replace(/=+$/, "");
          endpoint = `https://www.virustotal.com/api/v3/urls/${encodeURIComponent(urlId)}`;
          featureCode = "WEB-06";
          moduleName = "web";
        } else if (context.targetType === "domain") {
          const d = validateAndNormalizeDomain(input);
          endpoint = `https://www.virustotal.com/api/v3/domains/${encodeURIComponent(d.asciiDomain)}`;
          featureCode = "DOM-09";
          moduleName = "domain";
        } else if (context.targetType === "ip") {
          const ip = validateAndNormalizeIp(input);
          endpoint = `https://www.virustotal.com/api/v3/ip_addresses/${encodeURIComponent(ip.normalizedIp)}`;
          featureCode = "THR-03";
        } else {
          return {
            providerId: this.id,
            providerName: this.name,
            status: "unsupported",
            findings: [],
            entities: [],
            relationships: [],
            sources: [],
            observedAt: nowIso,
            queriedAt: nowIso,
            durationMs: 0,
            errors: [],
            confidence: "unverified",
            sensitivity: "public",
          };
        }

        const res = await fetchImpl(endpoint, {
          headers: { "x-apikey": apiKey, Accept: "application/json" },
          signal: combineAbortSignals(context.signal, 10_000),
        });

        if (res.status === 429) {
          return makeRateLimitedResult(this.id, this.name, started, nowIso, res);
        }

        // CRITICAL REQUIREMENT: Unknown hashes/indicators (HTTP 404) are NEVER classified as safe!
        if (res.status === 404) {
          return {
            providerId: this.id,
            providerName: this.name,
            status: "completed",
            findings: [
              {
                providerId: this.id,
                module: moduleName,
                featureCode,
                category: "VirusTotal Multi-Engine Reputation",
                title: `Unseen Indicator in VirusTotal (${context.canonicalTarget.slice(0, 32)})`,
                summary:
                  "VirusTotal has no prior observation of this indicator (HTTP 404). Absence of a record means UNVERIFIED/UNKNOWN—never conclusive proof of safety.",
                severity: "info",
                confidence: "unverified",
                sensitivity: "public",
                attributes: {
                  knownInCorpus: false,
                  verdictClassification: "unknown_unverified",
                  target: context.canonicalTarget,
                },
                observedAt: nowIso,
                queriedAt: nowIso,
                dedupKey: `vt-unknown:${context.canonicalTarget}`,
              },
            ],
            entities: [],
            relationships: [],
            sources: [],
            observedAt: nowIso,
            queriedAt: nowIso,
            durationMs: Date.now() - started,
            errors: [],
            confidence: "unverified",
            sensitivity: "public",
          };
        }

        if (!res.ok) {
          throw new Error(`VirusTotal returned HTTP ${res.status}`);
        }

        const rawText = await res.text();
        const json = JSON.parse(rawText) as {
          data?: {
            attributes?: {
              last_analysis_stats?: Record<string, number>;
              reputation?: number;
              last_analysis_date?: number;
              meaningful_name?: string;
            };
          };
        };

        const stats = json.data?.attributes?.last_analysis_stats ?? {};
        const malicious = Number(stats.malicious ?? 0);
        const suspicious = Number(stats.suspicious ?? 0);
        const harmless = Number(stats.harmless ?? 0);
        const undetected = Number(stats.undetected ?? 0);
        const totalEngines = malicious + suspicious + harmless + undetected;

        // Do not equate a single engine's detection with conclusive proof!
        const severity =
          malicious >= 5 ? "critical" : malicious >= 2 ? "high" : malicious === 1 || suspicious >= 1 ? "medium" : "info";
        const confidence =
          malicious >= 5 ? "high" : malicious >= 1 ? "medium" : totalEngines > 0 ? "medium" : "unverified";

        const observedAt = json.data?.attributes?.last_analysis_date
          ? new Date(json.data.attributes.last_analysis_date * 1000).toISOString()
          : nowIso;
        const sourceKey = `vt:${context.canonicalTarget}`;

        return {
          providerId: this.id,
          providerName: this.name,
          status: "completed",
          findings: [
            {
              providerId: this.id,
              module: moduleName,
              featureCode,
              category: "VirusTotal Multi-Engine Reputation",
              title: `VirusTotal Engines: ${malicious} malicious, ${suspicious} suspicious / ${totalEngines} total`,
              summary:
                malicious === 1
                  ? "Single-engine detection observed. Single-vendor heuristics can false-positive; corroborate with additional sources."
                  : `Multi-engine telemetry: ${malicious} malicious, ${suspicious} suspicious, ${harmless} harmless, ${undetected} undetected.`,
              severity,
              confidence,
              sensitivity: "public",
              attributes: {
                malicious,
                suspicious,
                harmless,
                undetected,
                totalEngines,
                communityReputation: json.data?.attributes?.reputation ?? null,
                verdict:
                  malicious >= 3 ? "malicious_consensus" : malicious >= 1 || suspicious >= 1 ? "suspicious_low_consensus" : "no_detections_observed",
              },
              sourceKey,
              observedAt,
              queriedAt: nowIso,
              dedupKey: `vt:${context.canonicalTarget}`,
            },
          ],
          entities: [],
          relationships: [],
          sources: [
            {
              key: sourceKey,
              providerId: this.id,
              sourceName: "VirusTotal API v3",
              sourceUrl: endpoint,
              sourceType: "api_response",
              queriedAt: nowIso,
              observedAt,
              citationLabel: `VirusTotal v3 telemetry for ${context.canonicalTarget}`,
              contentHash: sha256Hex(rawText),
            },
          ],
          observedAt,
          queriedAt: nowIso,
          durationMs: Date.now() - started,
          errors: [],
          confidence,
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
          errors: [{ code: "VT_ERROR", message: (err as Error).message }],
          confidence: "unverified",
          sensitivity: "public",
        };
      }
    },
  };
}

// -----------------------------------------------------------------------------
// 2. ABUSEIPDB API v2 (NET-07, THR-04)
// -----------------------------------------------------------------------------
export function createAbuseIpDbProvider(fetchImpl: typeof fetch = fetch): OsintProvider<string> {
  return {
    id: "abuseipdb",
    name: "AbuseIPDB IP Reputation API v2",
    category: "IP Abuse & Threat Intelligence",
    supportedTypes: ["ip"],
    requiresApiKey: true,
    apiKeyEnvVars: ["ABUSEIPDB_API_KEY"],
    freeTierAvailable: true,
    commercialNote: "Free Individual plan provides 1,000 checks/day.",
    dataSentDisclosure: "Sends target public IP address to api.abuseipdb.com.",
    isExternalSubmission: true,

    isConfigured() {
      return Boolean(getEnv().ABUSEIPDB_API_KEY?.trim());
    },

    validateInput(input: unknown): string {
      if (typeof input !== "string" || !input.trim()) throw new Error("Expected public IP");
      return validateAndNormalizeIp(input).normalizedIp;
    },

    async execute(input: string, context: InvestigationContext): Promise<ProviderResult> {
      const started = Date.now();
      const nowIso = new Date().toISOString();
      const apiKey = getEnv().ABUSEIPDB_API_KEY?.trim();
      if (!apiKey) {
        return makeNotConfiguredResult(this.id, this.name, this.apiKeyEnvVars, nowIso);
      }

      try {
        const ip = validateAndNormalizeIp(input).normalizedIp;
        const url = `https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(ip)}&maxAgeInDays=90`;
        const res = await fetchImpl(url, {
          headers: { Key: apiKey, Accept: "application/json" },
          signal: combineAbortSignals(context.signal, 9_000),
        });

        if (res.status === 429) {
          return makeRateLimitedResult(this.id, this.name, started, nowIso, res);
        }
        if (!res.ok) throw new Error(`AbuseIPDB returned HTTP ${res.status}`);

        const rawText = await res.text();
        const json = JSON.parse(rawText) as {
          data?: {
            abuseConfidenceScore?: number;
            totalReports?: number;
            numDistinctUsers?: number;
            usageType?: string;
            isp?: string;
            domain?: string;
            countryCode?: string;
            isTor?: boolean;
            lastReportedAt?: string;
          };
        };

        const d = json.data ?? {};
        const score = Number(d.abuseConfidenceScore ?? 0);
        const reports = Number(d.totalReports ?? 0);
        const sourceKey = `abuseipdb:${ip}`;

        return {
          providerId: this.id,
          providerName: this.name,
          status: "completed",
          findings: [
            {
              providerId: this.id,
              module: "threat",
              featureCode: "THR-04",
              category: "IP Abuse Confidence & Community Reports",
              title: `AbuseIPDB Score: ${score}% (${reports} report(s) from ${d.numDistinctUsers ?? 0} reporter(s))`,
              summary: `ISP: ${sanitizeUntrustedText(d.isp ?? "Unknown", 120)} | Usage Type: ${sanitizeUntrustedText(d.usageType ?? "Unknown", 80)} | Tor Exit Node: ${d.isTor ? "Yes" : "No"}. Community abuse reports on shared hosting/VPN IPs require contextual corroboration.`,
              severity: score >= 75 ? "high" : score >= 25 ? "medium" : reports > 0 ? "low" : "info",
              confidence: reports >= 3 ? "high" : "medium",
              sensitivity: "public",
              attributes: {
                ip,
                abuseConfidenceScore: score,
                totalReports: reports,
                distinctReporters: d.numDistinctUsers ?? 0,
                usageType: sanitizeUntrustedText(d.usageType ?? "", 100) || null,
                isp: sanitizeUntrustedText(d.isp ?? "", 120) || null,
                isTor: Boolean(d.isTor),
                verdict: score >= 75 ? "high_abuse_confidence" : score >= 20 ? "elevated_reports" : "low_or_no_reports",
              },
              sourceKey,
              observedAt: d.lastReportedAt ?? nowIso,
              queriedAt: nowIso,
              dedupKey: `thr-04:${ip}`,
            },
          ],
          entities: [],
          relationships: [],
          sources: [
            {
              key: sourceKey,
              providerId: this.id,
              sourceName: "AbuseIPDB API v2",
              sourceUrl: `https://www.abuseipdb.com/check/${encodeURIComponent(ip)}`,
              sourceType: "api_response",
              queriedAt: nowIso,
              observedAt: d.lastReportedAt ?? nowIso,
              citationLabel: `AbuseIPDB 90-day check for ${ip}`,
              contentHash: sha256Hex(rawText),
            },
          ],
          observedAt: d.lastReportedAt ?? nowIso,
          queriedAt: nowIso,
          durationMs: Date.now() - started,
          errors: [],
          confidence: "high",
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
          errors: [{ code: "ABUSEIPDB_ERROR", message: (err as Error).message }],
          confidence: "unverified",
          sensitivity: "public",
        };
      }
    },
  };
}

// -----------------------------------------------------------------------------
// 3. GOOGLE SAFE BROWSING API v4 (WEB-07, THR-02)
// -----------------------------------------------------------------------------
export function createGoogleSafeBrowsingProvider(fetchImpl: typeof fetch = fetch): OsintProvider<string> {
  return {
    id: "google-safe-browsing",
    name: "Google Safe Browsing Lookup API v4",
    category: "Phishing & Malicious URL Intelligence",
    supportedTypes: ["url"],
    requiresApiKey: true,
    apiKeyEnvVars: ["GOOGLE_SAFE_BROWSING_API_KEY"],
    freeTierAvailable: true,
    commercialNote: "Google Safe Browsing v4 is free for non-commercial lookup; Google Cloud Web Risk API is required for commercial use.",
    dataSentDisclosure: "Sends canonical URL to safebrowsing.googleapis.com threatMatches:find.",
    isExternalSubmission: true,

    isConfigured() {
      return Boolean(getEnv().GOOGLE_SAFE_BROWSING_API_KEY?.trim());
    },

    validateInput(input: unknown): string {
      if (typeof input !== "string" || !input.trim()) throw new Error("Expected URL");
      return validateAndNormalizeUrl(input).normalizedUrl;
    },

    async execute(input: string, context: InvestigationContext): Promise<ProviderResult> {
      const started = Date.now();
      const nowIso = new Date().toISOString();
      const apiKey = getEnv().GOOGLE_SAFE_BROWSING_API_KEY?.trim();
      if (!apiKey) {
        return makeNotConfiguredResult(this.id, this.name, this.apiKeyEnvVars, nowIso);
      }

      try {
        const normalizedUrl = validateAndNormalizeUrl(input).normalizedUrl;
        const endpoint = `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(apiKey)}`;
        const body = {
          client: { clientId: "sentinel-osint", clientVersion: "1.0.0" },
          threatInfo: {
            threatTypes: [
              "MALWARE",
              "SOCIAL_ENGINEERING",
              "UNWANTED_SOFTWARE",
              "POTENTIALLY_HARMFUL_APPLICATION",
            ],
            platformTypes: ["ANY_PLATFORM"],
            threatEntryTypes: ["URL"],
            threatEntries: [{ url: normalizedUrl }],
          },
        };

        const res = await fetchImpl(endpoint, {
          method: "POST",
          headers: { "Content-Type": "application/json", Accept: "application/json" },
          body: JSON.stringify(body),
          signal: combineAbortSignals(context.signal, 9_000),
        });

        if (res.status === 429) {
          return makeRateLimitedResult(this.id, this.name, started, nowIso, res);
        }
        if (!res.ok) throw new Error(`Safe Browsing returned HTTP ${res.status}`);

        const rawText = await res.text();
        const json = JSON.parse(rawText) as {
          matches?: Array<{ threatType?: string; platformType?: string }>;
        };
        const matches = json.matches ?? [];
        const threatTypes = Array.from(
          new Set(matches.map((m) => sanitizeUntrustedText(m.threatType ?? "UNKNOWN", 64)))
        );
        const sourceKey = `gsb:${normalizedUrl}`;

        return {
          providerId: this.id,
          providerName: this.name,
          status: "completed",
          findings: [
            {
              providerId: this.id,
              module: "web",
              featureCode: "WEB-07",
              category: "Phishing & Safe Browsing Reputation",
              title:
                threatTypes.length > 0
                  ? `Safe Browsing Threat Match: ${threatTypes.join(", ")}`
                  : "No active Google Safe Browsing blocklist match",
              summary:
                threatTypes.length > 0
                  ? `Google Safe Browsing flagged URL for: ${threatTypes.join(", ")}.`
                  : "URL is not currently listed on Google Safe Browsing threat lists (absence from blocklists does not guarantee benign intent).",
              severity: threatTypes.length > 0 ? "critical" : "info",
              confidence: threatTypes.length > 0 ? "confirmed" : "medium",
              sensitivity: "public",
              attributes: {
                url: normalizedUrl,
                matchedThreatTypes: threatTypes,
                verdict: threatTypes.length > 0 ? "malicious_listed" : "not_listed",
              },
              sourceKey,
              observedAt: nowIso,
              queriedAt: nowIso,
              dedupKey: `web-07:${normalizedUrl}`,
            },
          ],
          entities: [],
          relationships: [],
          sources: [
            {
              key: sourceKey,
              providerId: this.id,
              sourceName: "Google Safe Browsing API v4",
              sourceType: "api_response",
              queriedAt: nowIso,
              observedAt: nowIso,
              citationLabel: "Google Safe Browsing v4 threatMatches:find",
              contentHash: sha256Hex(rawText),
            },
          ],
          observedAt: nowIso,
          queriedAt: nowIso,
          durationMs: Date.now() - started,
          errors: [],
          confidence: threatTypes.length > 0 ? "confirmed" : "medium",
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
          errors: [{ code: "GSB_ERROR", message: (err as Error).message }],
          confidence: "unverified",
          sensitivity: "public",
        };
      }
    },
  };
}

// -----------------------------------------------------------------------------
// 4. HAVE I BEEN PWNED API v3 (ID-04) — Authorized Breach Metadata Only
// -----------------------------------------------------------------------------
export function createHibpProvider(fetchImpl: typeof fetch = fetch): OsintProvider<string> {
  return {
    id: "hibp",
    name: "Have I Been Pwned Breach Exposure API v3",
    category: "Authorized Identity Exposure",
    supportedTypes: ["email"],
    requiresApiKey: true,
    apiKeyEnvVars: ["HIBP_API_KEY"],
    freeTierAvailable: false,
    commercialNote: "Requires paid Have I Been Pwned API v3 subscription key. Never retrieves plaintext passwords or raw credential dumps.",
    dataSentDisclosure: "Sends normalized email address to haveibeenpwned.com/api/v3/breachedaccount (requires explicit consent).",
    isExternalSubmission: true,

    isConfigured() {
      return Boolean(getEnv().HIBP_API_KEY?.trim());
    },

    validateInput(input: unknown): string {
      if (typeof input !== "string" || !input.trim()) throw new Error("Expected email address");
      return validateAndNormalizeEmail(input).normalizedEmail;
    },

    async execute(input: string, context: InvestigationContext): Promise<ProviderResult> {
      const started = Date.now();
      const nowIso = new Date().toISOString();
      const apiKey = getEnv().HIBP_API_KEY?.trim();
      if (!apiKey) {
        return makeNotConfiguredResult(this.id, this.name, this.apiKeyEnvVars, nowIso);
      }

      if (!context.externalConsentGranted) {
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
          durationMs: 0,
          errors: [
            {
              code: "CONSENT_REQUIRED",
              message: "Explicit analyst consent is required before sending email identifiers to external breach providers.",
            },
          ],
          confidence: "unverified",
          sensitivity: "sensitive_redacted",
        };
      }

      try {
        const email = validateAndNormalizeEmail(input).normalizedEmail;
        const url = `https://haveibeenpwned.com/api/v3/breachedaccount/${encodeURIComponent(email)}?truncateResponse=false`;
        const res = await fetchImpl(url, {
          headers: {
            "hibp-api-key": apiKey,
            "User-Agent": "SentinelOSINT-DefensivePlatform/1.0",
            Accept: "application/json",
          },
          signal: combineAbortSignals(context.signal, 9_000),
        });

        if (res.status === 429) {
          return makeRateLimitedResult(this.id, this.name, started, nowIso, res);
        }

        if (res.status === 404) {
          return {
            providerId: this.id,
            providerName: this.name,
            status: "completed",
            findings: [
              {
                providerId: this.id,
                module: "identity",
                featureCode: "ID-04",
                category: "Authorized Breach Exposure",
                title: "Zero known public breaches indexed in Have I Been Pwned",
                summary: `Email '${email}' did not match any public breach incident in the HIBP v3 corpus.`,
                severity: "info",
                confidence: "confirmed",
                sensitivity: "public",
                attributes: { breachCount: 0, breaches: [] },
                observedAt: nowIso,
                queriedAt: nowIso,
                dedupKey: `id-04:${email}`,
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

        if (!res.ok) throw new Error(`HIBP returned HTTP ${res.status}`);

        const rawText = await res.text();
        const breaches = JSON.parse(rawText) as Array<{
          Name?: string;
          Title?: string;
          Domain?: string;
          BreachDate?: string;
          DataClasses?: string[];
          IsVerified?: boolean;
        }>;

        const sourceKey = `hibp:${email}`;
        return {
          providerId: this.id,
          providerName: this.name,
          status: "completed",
          findings: [
            {
              providerId: this.id,
              module: "identity",
              featureCode: "ID-04",
              category: "Authorized Breach Exposure",
              title: `Appears in ${breaches.length} documented breach incident(s)`,
              summary: `Incidents: ${breaches.slice(0, 6).map((b) => `${sanitizeUntrustedText(b.Title ?? b.Name ?? "Breach", 80)} (${b.BreachDate ?? "N/A"})`).join(", ")}. Only incident metadata & exposed data classes are reported—passwords and dumps are never retrieved.`,
              severity: breaches.length >= 3 ? "high" : "medium",
              confidence: "confirmed",
              sensitivity: "sensitive_redacted",
              attributes: {
                breachCount: breaches.length,
                breaches: breaches.slice(0, 30).map((b) => ({
                  name: sanitizeUntrustedText(b.Title ?? b.Name ?? "", 100),
                  domain: sanitizeUntrustedText(b.Domain ?? "", 120),
                  breachDate: b.BreachDate ?? null,
                  isVerified: Boolean(b.IsVerified),
                  dataClasses: (b.DataClasses ?? []).map((c) => sanitizeUntrustedText(c, 60)),
                })),
              },
              sourceKey,
              observedAt: nowIso,
              queriedAt: nowIso,
              dedupKey: `id-04:${email}`,
            },
          ],
          entities: [],
          relationships: [],
          sources: [
            {
              key: sourceKey,
              providerId: this.id,
              sourceName: "Have I Been Pwned API v3",
              sourceUrl: "https://haveibeenpwned.com/API/v3",
              sourceType: "api_response",
              queriedAt: nowIso,
              observedAt: nowIso,
              citationLabel: `HIBP v3 breach metadata lookup (${breaches.length} incidents)`,
              contentHash: sha256Hex(rawText),
            },
          ],
          observedAt: nowIso,
          queriedAt: nowIso,
          durationMs: Date.now() - started,
          errors: [],
          confidence: "confirmed",
          sensitivity: "sensitive_redacted",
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
          errors: [{ code: "HIBP_ERROR", message: (err as Error).message }],
          confidence: "unverified",
          sensitivity: "sensitive_redacted",
        };
      }
    },
  };
}

// -----------------------------------------------------------------------------
// 5. IPINFO GEOIP ESTIMATE (NET-06)
// -----------------------------------------------------------------------------
export function createIpInfoProvider(fetchImpl: typeof fetch = fetch): OsintProvider<string> {
  return {
    id: "ipinfo",
    name: "IPinfo Coarse Network GeoIP Estimator",
    category: "IP Geolocation Estimate",
    supportedTypes: ["ip"],
    requiresApiKey: true,
    apiKeyEnvVars: ["IPINFO_TOKEN"],
    freeTierAvailable: true,
    commercialNote: "Free Lite / 50k monthly requests tier available with IPINFO_TOKEN.",
    dataSentDisclosure: "Sends public IP address to ipinfo.io.",
    isExternalSubmission: true,

    isConfigured() {
      return Boolean(getEnv().IPINFO_TOKEN?.trim());
    },

    validateInput(input: unknown): string {
      if (typeof input !== "string" || !input.trim()) throw new Error("Expected public IP");
      return validateAndNormalizeIp(input).normalizedIp;
    },

    async execute(input: string, context: InvestigationContext): Promise<ProviderResult> {
      const started = Date.now();
      const nowIso = new Date().toISOString();
      const token = getEnv().IPINFO_TOKEN?.trim();
      if (!token) {
        return makeNotConfiguredResult(this.id, this.name, this.apiKeyEnvVars, nowIso);
      }

      try {
        const ip = validateAndNormalizeIp(input).normalizedIp;
        const url = `https://ipinfo.io/${encodeURIComponent(ip)}/json`;
        const res = await fetchImpl(url, {
          headers: { Authorization: `Bearer ${token}`, Accept: "application/json" },
          signal: combineAbortSignals(context.signal, 8_000),
        });

        if (res.status === 429) {
          return makeRateLimitedResult(this.id, this.name, started, nowIso, res);
        }
        if (!res.ok) throw new Error(`IPinfo returned HTTP ${res.status}`);

        const rawText = await res.text();
        const d = JSON.parse(rawText) as Record<string, unknown>;
        const sourceKey = `ipinfo:${ip}`;

        return {
          providerId: this.id,
          providerName: this.name,
          status: "completed",
          findings: [
            {
              providerId: this.id,
              module: "network",
              featureCode: "NET-06",
              category: "Coarse IP Geolocation Estimate",
              title: `Estimated Routing Region: ${sanitizeUntrustedText(d.city ?? "Unknown City", 80)}, ${sanitizeUntrustedText(d.region ?? "", 80)} (${sanitizeUntrustedText(d.country ?? "N/A", 16)})`,
              summary:
                "ACCURACY CAVEAT: GeoIP reflects coarse ISP/POP/datacenter routing registration—NEVER precise physical or residential personal location.",
              severity: "info",
              confidence: "low",
              sensitivity: "public",
              attributes: {
                country: sanitizeUntrustedText(d.country ?? "", 16) || null,
                region: sanitizeUntrustedText(d.region ?? "", 80) || null,
                city: sanitizeUntrustedText(d.city ?? "", 80) || null,
                org: sanitizeUntrustedText(d.org ?? "", 160) || null,
                timezone: sanitizeUntrustedText(d.timezone ?? "", 64) || null,
                anycast: Boolean(d.anycast),
                accuracyDisclaimer:
                  "Coarse ISP/network GeoIP estimate only; unsuitable for physical person localization.",
              },
              sourceKey,
              observedAt: nowIso,
              queriedAt: nowIso,
              dedupKey: `net-06:${ip}`,
            },
          ],
          entities: [],
          relationships: [],
          sources: [
            {
              key: sourceKey,
              providerId: this.id,
              sourceName: "IPinfo API",
              sourceUrl: `https://ipinfo.io/${encodeURIComponent(ip)}`,
              sourceType: "api_response",
              queriedAt: nowIso,
              observedAt: nowIso,
              citationLabel: `IPinfo network GeoIP record for ${ip}`,
              contentHash: sha256Hex(rawText),
            },
          ],
          observedAt: nowIso,
          queriedAt: nowIso,
          durationMs: Date.now() - started,
          errors: [],
          confidence: "low",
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
          errors: [{ code: "IPINFO_ERROR", message: (err as Error).message }],
          confidence: "unverified",
          sensitivity: "public",
        };
      }
    },
  };
}

// -----------------------------------------------------------------------------
// 6. SHODAN PASSIVE HOST OBSERVATIONS (NET-09)
// -----------------------------------------------------------------------------
export function createShodanProvider(fetchImpl: typeof fetch = fetch): OsintProvider<string> {
  return {
    id: "shodan",
    name: "Shodan Passive Host Observations API",
    category: "Passive Infrastructure Intelligence",
    supportedTypes: ["ip"],
    requiresApiKey: true,
    apiKeyEnvVars: ["SHODAN_API_KEY"],
    freeTierAvailable: true,
    commercialNote: "Queries Shodan's pre-indexed passive database only (no active port scanning triggered).",
    dataSentDisclosure: "Sends public IP address to api.shodan.io.",
    isExternalSubmission: true,

    isConfigured() {
      return Boolean(getEnv().SHODAN_API_KEY?.trim());
    },

    validateInput(input: unknown): string {
      if (typeof input !== "string" || !input.trim()) throw new Error("Expected public IP");
      return validateAndNormalizeIp(input).normalizedIp;
    },

    async execute(input: string, context: InvestigationContext): Promise<ProviderResult> {
      const started = Date.now();
      const nowIso = new Date().toISOString();
      const key = getEnv().SHODAN_API_KEY?.trim();
      if (!key) {
        return makeNotConfiguredResult(this.id, this.name, this.apiKeyEnvVars, nowIso);
      }

      try {
        const ip = validateAndNormalizeIp(input).normalizedIp;
        const endpoint = `https://api.shodan.io/shodan/host/${encodeURIComponent(ip)}?key=${encodeURIComponent(key)}`;
        const res = await fetchImpl(endpoint, {
          headers: { Accept: "application/json" },
          signal: combineAbortSignals(context.signal, 10_000),
        });

        if (res.status === 429) {
          return makeRateLimitedResult(this.id, this.name, started, nowIso, res);
        }
        if (res.status === 404) {
          return {
            providerId: this.id,
            providerName: this.name,
            status: "completed",
            findings: [
              {
                providerId: this.id,
                module: "network",
                featureCode: "NET-09",
                category: "Passive Service Observations (Shodan)",
                title: `No indexed services in Shodan for ${ip}`,
                summary: "Shodan has no recent passive banner observations for this IP.",
                severity: "info",
                confidence: "medium",
                sensitivity: "public",
                attributes: { ip, ports: [] },
                observedAt: nowIso,
                queriedAt: nowIso,
                dedupKey: `shodan-404:${ip}`,
              },
            ],
            entities: [],
            relationships: [],
            sources: [],
            observedAt: nowIso,
            queriedAt: nowIso,
            durationMs: Date.now() - started,
            errors: [],
            confidence: "medium",
            sensitivity: "public",
          };
        }
        if (!res.ok) throw new Error(`Shodan returned HTTP ${res.status}`);

        const rawText = await res.text();
        const data = JSON.parse(rawText) as {
          ports?: number[];
          os?: string;
          org?: string;
          isp?: string;
          last_update?: string;
          vulns?: string[];
          tags?: string[];
        };
        const ports = (data.ports ?? []).slice(0, 100);
        const sourceKey = `shodan:${ip}`;

        return {
          providerId: this.id,
          providerName: this.name,
          status: "completed",
          findings: [
            {
              providerId: this.id,
              module: "network",
              featureCode: "NET-09",
              category: "Passive Service Observations (Shodan)",
              title: `Shodan Passive Index: ${ports.length} exposed port(s) [${ports.slice(0, 12).join(", ")}]`,
              summary: `Org: ${sanitizeUntrustedText(data.org ?? "N/A", 120)} | Last Indexed: ${data.last_update ?? "N/A"} | Tags: ${(data.tags ?? []).join(", ") || "None"}.`,
              severity: (data.vulns?.length ?? 0) > 0 ? "high" : ports.length > 10 ? "medium" : "info",
              confidence: "high",
              sensitivity: "public",
              attributes: {
                ip,
                ports,
                os: sanitizeUntrustedText(data.os ?? "", 80) || null,
                tags: (data.tags ?? []).map((t) => sanitizeUntrustedText(t, 40)),
                unverifiedCveMatches: (data.vulns ?? []).slice(0, 30),
              },
              sourceKey,
              observedAt: data.last_update ?? nowIso,
              queriedAt: nowIso,
              dedupKey: `net-09-shodan:${ip}`,
            },
          ],
          entities: [],
          relationships: [],
          sources: [
            {
              key: sourceKey,
              providerId: this.id,
              sourceName: "Shodan Host API",
              sourceUrl: `https://www.shodan.io/host/${encodeURIComponent(ip)}`,
              sourceType: "api_response",
              queriedAt: nowIso,
              observedAt: data.last_update ?? nowIso,
              citationLabel: `Shodan passive host index for ${ip}`,
              contentHash: sha256Hex(rawText),
            },
          ],
          observedAt: data.last_update ?? nowIso,
          queriedAt: nowIso,
          durationMs: Date.now() - started,
          errors: [],
          confidence: "high",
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
          errors: [{ code: "SHODAN_ERROR", message: (err as Error).message }],
          confidence: "unverified",
          sensitivity: "public",
        };
      }
    },
  };
}

// -----------------------------------------------------------------------------
// 7. CENSYS HOST API v2 (NET-09, NET-10)
// -----------------------------------------------------------------------------
export function createCensysProvider(fetchImpl: typeof fetch = fetch): OsintProvider<string> {
  return {
    id: "censys",
    name: "Censys Search Host Intelligence API v2",
    category: "Passive Infrastructure Intelligence",
    supportedTypes: ["ip"],
    requiresApiKey: true,
    apiKeyEnvVars: ["CENSYS_PAT", "CENSYS_API_ID", "CENSYS_API_SECRET"],
    freeTierAvailable: true,
    commercialNote: "Free tier capped at ~250 queries/month (~0.4 req/s).",
    dataSentDisclosure: "Sends public IP address to search.censys.io/api/v2/hosts.",
    isExternalSubmission: true,

    isConfigured() {
      const env = getEnv();
      return Boolean(
        env.CENSYS_PAT?.trim() || (env.CENSYS_API_ID?.trim() && env.CENSYS_API_SECRET?.trim())
      );
    },

    validateInput(input: unknown): string {
      if (typeof input !== "string" || !input.trim()) throw new Error("Expected public IP");
      return validateAndNormalizeIp(input).normalizedIp;
    },

    async execute(input: string, context: InvestigationContext): Promise<ProviderResult> {
      const started = Date.now();
      const nowIso = new Date().toISOString();
      const env = getEnv();
      if (!this.isConfigured()) {
        return makeNotConfiguredResult(this.id, this.name, this.apiKeyEnvVars, nowIso);
      }

      try {
        const ip = validateAndNormalizeIp(input).normalizedIp;
        const url = `https://search.censys.io/api/v2/hosts/${encodeURIComponent(ip)}`;
        const authHeader = env.CENSYS_PAT?.trim()
          ? `Bearer ${env.CENSYS_PAT.trim()}`
          : `Basic ${Buffer.from(`${env.CENSYS_API_ID!.trim()}:${env.CENSYS_API_SECRET!.trim()}`).toString("base64")}`;

        const res = await fetchImpl(url, {
          headers: { Authorization: authHeader, Accept: "application/json" },
          signal: combineAbortSignals(context.signal, 10_000),
        });

        if (res.status === 429) {
          return makeRateLimitedResult(this.id, this.name, started, nowIso, res);
        }
        if (!res.ok) throw new Error(`Censys returned HTTP ${res.status}`);

        const rawText = await res.text();
        const json = JSON.parse(rawText) as {
          result?: {
            services?: Array<{ port?: number; service_name?: string; transport_protocol?: string }>;
            last_updated_at?: string;
          };
        };

        const services = (json.result?.services ?? []).map((s) => ({
          port: s.port,
          service: sanitizeUntrustedText(s.service_name ?? "UNKNOWN", 60),
          protocol: sanitizeUntrustedText(s.transport_protocol ?? "TCP", 16),
        }));
        const sourceKey = `censys:${ip}`;

        return {
          providerId: this.id,
          providerName: this.name,
          status: "completed",
          findings: [
            {
              providerId: this.id,
              module: "network",
              featureCode: "NET-10",
              category: "Passive Host Observations (Censys)",
              title: `Censys Host Index: ${services.length} observed service(s)`,
              summary:
                services.length > 0
                  ? services.slice(0, 10).map((s) => `${s.port}/${s.protocol} (${s.service})`).join(", ")
                  : `Zero active services observed in Censys for ${ip}.`,
              severity: "info",
              confidence: "high",
              sensitivity: "public",
              attributes: { ip, services, lastUpdatedAt: json.result?.last_updated_at ?? null },
              sourceKey,
              observedAt: json.result?.last_updated_at ?? nowIso,
              queriedAt: nowIso,
              dedupKey: `net-10-censys:${ip}`,
            },
          ],
          entities: [],
          relationships: [],
          sources: [
            {
              key: sourceKey,
              providerId: this.id,
              sourceName: "Censys Search API v2",
              sourceUrl: `https://search.censys.io/hosts/${encodeURIComponent(ip)}`,
              sourceType: "api_response",
              queriedAt: nowIso,
              observedAt: json.result?.last_updated_at ?? nowIso,
              citationLabel: `Censys v2 host observation for ${ip}`,
              contentHash: sha256Hex(rawText),
            },
          ],
          observedAt: json.result?.last_updated_at ?? nowIso,
          queriedAt: nowIso,
          durationMs: Date.now() - started,
          errors: [],
          confidence: "high",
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
          errors: [{ code: "CENSYS_ERROR", message: (err as Error).message }],
          confidence: "unverified",
          sensitivity: "public",
        };
      }
    },
  };
}

// -----------------------------------------------------------------------------
// 8. BRAVE WEB SEARCH OFFICIAL API (SRCH-01, SRCH-02, SRCH-03, ORG-01, WEB-12)
// -----------------------------------------------------------------------------
export function createBraveSearchProvider(fetchImpl: typeof fetch = fetch): OsintProvider<string> {
  return {
    id: "brave-search",
    name: "Brave Official Web Search API",
    category: "Search & Public Web Discovery",
    supportedTypes: ["domain", "organization", "username", "url"],
    requiresApiKey: true,
    apiKeyEnvVars: ["BRAVE_SEARCH_API_KEY"],
    freeTierAvailable: true,
    commercialNote: "Uses official Brave Search REST API (replaces prohibited search-engine HTML scraping).",
    dataSentDisclosure: "Sends search query string to api.search.brave.com.",
    isExternalSubmission: true,

    isConfigured() {
      return Boolean(getEnv().BRAVE_SEARCH_API_KEY?.trim());
    },

    validateInput(input: unknown): string {
      if (typeof input !== "string" || !input.trim()) throw new Error("Expected search target");
      return input.trim();
    },

    async execute(input: string, context: InvestigationContext): Promise<ProviderResult> {
      const started = Date.now();
      const nowIso = new Date().toISOString();
      const key = getEnv().BRAVE_SEARCH_API_KEY?.trim();
      if (!key) {
        return makeNotConfiguredResult(this.id, this.name, this.apiKeyEnvVars, nowIso);
      }

      try {
        const freshness =
          typeof context.extraOptions?.freshness === "string"
            ? context.extraOptions.freshness
            : undefined;
        let q = input.trim();
        if (context.targetType === "domain") {
          q = `site:${validateAndNormalizeDomain(input).asciiDomain}`;
        } else if (context.targetType === "url") {
          q = `"${validateAndNormalizeUrl(input).normalizedUrl}"`;
        } else if (context.targetType === "username") {
          q = `"${input.trim()}"`;
        }

        const params = new URLSearchParams({ q, count: "10" });
        if (freshness && ["pd", "pw", "pm", "py"].includes(freshness)) {
          params.set("freshness", freshness);
        }

        const endpoint = `https://api.search.brave.com/res/v1/web/search?${params.toString()}`;
        const res = await fetchImpl(endpoint, {
          headers: {
            Accept: "application/json",
            "X-Subscription-Token": key,
          },
          signal: combineAbortSignals(context.signal, 9_000),
        });

        if (res.status === 429) {
          return makeRateLimitedResult(this.id, this.name, started, nowIso, res);
        }
        if (!res.ok) throw new Error(`Brave Search API returned HTTP ${res.status}`);

        const rawText = await res.text();
        const json = JSON.parse(rawText) as {
          web?: { results?: Array<{ title?: string; url?: string; description?: string; age?: string }> };
        };

        // SRCH-02: Local Canonical URL Deduplication
        const seenCanonical = new Set<string>();
        const dedupedResults: Array<{ title: string; url: string; description: string; age?: string }> = [];

        for (const item of json.web?.results ?? []) {
          const safeHref = sanitizeExternalHref(item.url);
          if (!safeHref) continue;
          const canon = canonicalizeUrlForDedup(safeHref);
          if (!canon || seenCanonical.has(canon)) continue;
          seenCanonical.add(canon);
          dedupedResults.push({
            title: sanitizeUntrustedText(item.title ?? safeHref, 240),
            url: safeHref,
            description: sanitizeUntrustedText(item.description ?? "", 400),
            age: item.age ? sanitizeUntrustedText(item.age, 40) : undefined,
          });
        }

        const sourceKey = `brave:${q}`;
        return {
          providerId: this.id,
          providerName: this.name,
          status: "completed",
          findings: [
            {
              providerId: this.id,
              module: context.targetType === "organization" ? "organization" : "search",
              featureCode:
                context.targetType === "organization"
                  ? "ORG-01"
                  : context.targetType === "domain"
                    ? "WEB-12"
                    : "SRCH-01",
              category: "Authorized Web Search & Indexing Evidence",
              title: `Web Search (${q}): ${dedupedResults.length} deduplicated public result(s)`,
              summary:
                dedupedResults.length > 0
                  ? dedupedResults.slice(0, 3).map((r) => `${r.title} (${r.url})`).join(" | ")
                  : `Zero indexed public results returned for query '${q}'.`,
              severity: "info",
              confidence: "medium",
              sensitivity: "public",
              attributes: {
                query: q,
                freshnessFilter: freshness ?? null,
                rawCount: json.web?.results?.length ?? 0,
                deduplicatedCount: dedupedResults.length,
                results: dedupedResults,
              },
              sourceKey,
              observedAt: nowIso,
              queriedAt: nowIso,
              dedupKey: `brave:${q}:${freshness ?? "all"}`,
            },
          ],
          entities: dedupedResults.slice(0, 5).map((r) => ({
            entityType: "url" as const,
            canonicalValue: r.url,
            label: r.title,
            confidence: "medium" as const,
          })),
          relationships: [],
          sources: [
            {
              key: sourceKey,
              providerId: this.id,
              sourceName: "Brave Web Search API v1",
              sourceType: "api_response",
              queriedAt: nowIso,
              observedAt: nowIso,
              citationLabel: `Brave Search query '${q}'`,
              contentHash: sha256Hex(rawText),
            },
          ],
          observedAt: nowIso,
          queriedAt: nowIso,
          durationMs: Date.now() - started,
          errors: [],
          confidence: "medium",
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
          errors: [{ code: "BRAVE_SEARCH_ERROR", message: (err as Error).message }],
          confidence: "unverified",
          sensitivity: "public",
        };
      }
    },
  };
}

// -----------------------------------------------------------------------------
// 9. THREATFOX / OPENCTI INDICATOR ENRICHMENT (THR-05, THR-06)
// -----------------------------------------------------------------------------
export function createThreatFoxProvider(fetchImpl: typeof fetch = fetch): OsintProvider<string> {
  return {
    id: "threatfox-opencti",
    name: "abuse.ch ThreatFox & OpenCTI Indicator Enrichment",
    category: "Threat Intelligence Feeds",
    supportedTypes: ["hash", "domain", "ip", "url"],
    requiresApiKey: true,
    apiKeyEnvVars: ["THREATFOX_AUTH_KEY"],
    freeTierAvailable: true,
    commercialNote: "Requires free community Auth-Key from abuse.ch ThreatFox.",
    dataSentDisclosure: "Queries threatfox-api.abuse.ch/api/v1/ for known malware IOCs.",
    isExternalSubmission: true,

    isConfigured() {
      return Boolean(getEnv().THREATFOX_AUTH_KEY?.trim());
    },

    validateInput(input: unknown): string {
      if (typeof input !== "string" || !input.trim()) throw new Error("Expected IOC string");
      return input.trim();
    },

    async execute(input: string, context: InvestigationContext): Promise<ProviderResult> {
      const started = Date.now();
      const nowIso = new Date().toISOString();
      const authKey = getEnv().THREATFOX_AUTH_KEY?.trim();
      if (!authKey) {
        return makeNotConfiguredResult(this.id, this.name, this.apiKeyEnvVars, nowIso);
      }

      try {
        const payload =
          context.targetType === "hash"
            ? { query: "search_hash", hash: validateAndNormalizeHash(input).normalizedHash }
            : { query: "search_ioc", search_term: context.canonicalTarget };

        const res = await fetchImpl("https://threatfox-api.abuse.ch/api/v1/", {
          method: "POST",
          headers: { "Auth-Key": authKey, "Content-Type": "application/json", Accept: "application/json" },
          body: JSON.stringify(payload),
          signal: combineAbortSignals(context.signal, 9_000),
        });

        if (res.status === 429) {
          return makeRateLimitedResult(this.id, this.name, started, nowIso, res);
        }
        if (!res.ok) throw new Error(`ThreatFox returned HTTP ${res.status}`);

        const rawText = await res.text();
        const json = JSON.parse(rawText) as {
          query_status?: string;
          data?: Array<{
            malware_printable?: string;
            threat_type?: string;
            confidence_level?: number;
            first_seen?: string;
          }>;
        };

        const hits = Array.isArray(json.data) ? json.data : [];
        const sourceKey = `threatfox:${context.canonicalTarget}`;

        return {
          providerId: this.id,
          providerName: this.name,
          status: "completed",
          findings: [
            {
              providerId: this.id,
              module: "threat",
              featureCode: "THR-06",
              category: "Threat Feed Enrichment (ThreatFox)",
              title:
                hits.length > 0
                  ? `Matched ${hits.length} ThreatFox IOC entry/entries (${sanitizeUntrustedText(hits[0].malware_printable ?? "Malware", 80)})`
                  : "Not present in abuse.ch ThreatFox IOC feed",
              summary:
                hits.length > 0
                  ? hits
                      .slice(0, 4)
                      .map((h) => `${sanitizeUntrustedText(h.malware_printable ?? "Unknown", 80)} [${sanitizeUntrustedText(h.threat_type ?? "", 60)}]`)
                      .join(" | ")
                  : "No active ThreatFox botnet/malware IOC record matched.",
              severity: hits.length > 0 ? "critical" : "info",
              confidence: hits.length > 0 ? "high" : "medium",
              sensitivity: "public",
              attributes: {
                matchedCount: hits.length,
                hits: hits.slice(0, 10),
                verdict: hits.length > 0 ? "known_ioc_match" : "no_feed_match",
              },
              sourceKey,
              observedAt: nowIso,
              queriedAt: nowIso,
              dedupKey: `thr-06:${context.canonicalTarget}`,
            },
          ],
          entities: [],
          relationships: [],
          sources: [
            {
              key: sourceKey,
              providerId: this.id,
              sourceName: "abuse.ch ThreatFox API v1",
              sourceUrl: "https://threatfox.abuse.ch/",
              sourceType: "api_response",
              queriedAt: nowIso,
              observedAt: nowIso,
              citationLabel: `ThreatFox IOC lookup for ${context.canonicalTarget}`,
              contentHash: sha256Hex(rawText),
            },
          ],
          observedAt: nowIso,
          queriedAt: nowIso,
          durationMs: Date.now() - started,
          errors: [],
          confidence: hits.length > 0 ? "high" : "medium",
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
          errors: [{ code: "THREATFOX_ERROR", message: (err as Error).message }],
          confidence: "unverified",
          sensitivity: "public",
        };
      }
    },
  };
}

export const virusTotalProvider = createVirusTotalProvider();
export const abuseIpDbProvider = createAbuseIpDbProvider();
export const googleSafeBrowsingProvider = createGoogleSafeBrowsingProvider();
export const hibpProvider = createHibpProvider();
export const ipInfoProvider = createIpInfoProvider();
export const shodanProvider = createShodanProvider();
export const censysProvider = createCensysProvider();
export const braveSearchProvider = createBraveSearchProvider();
export const threatFoxProvider = createThreatFoxProvider();
