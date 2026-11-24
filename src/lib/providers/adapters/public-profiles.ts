import { getEnv } from "@/lib/config/env";
import { sha256Hex } from "@/lib/auth/crypto";
import { sanitizeExternalHref, sanitizeUntrustedText } from "@/lib/security/sanitize";
import { combineAbortSignals } from "@/lib/utils";
import { validateAndNormalizeOrganization, validateAndNormalizeUsername } from "@/lib/providers/validators";
import type {
  ExtractedEntity,
  ExtractedRelationship,
  InvestigationContext,
  NormalizedFinding,
  OsintProvider,
  ProviderErrorDetail,
  ProviderResult,
  SourceCitation,
} from "@/lib/providers/types";

interface PlatformProbeResult {
  platform: string;
  state: "found" | "not_found" | "rate_limited" | "error";
  profileUrl?: string;
  apiUrl: string;
  displayName?: string;
  bio?: string;
  createdAt?: string;
  externalLinks?: string[];
  rawPayload?: string;
  errorMessage?: string;
}

export function createPublicProfilesProvider(fetchImpl: typeof fetch = fetch): OsintProvider<string> {
  async function probeGitHub(handle: string, isOrg: boolean, signal?: AbortSignal): Promise<PlatformProbeResult> {
    const env = getEnv();
    const apiUrl = isOrg
      ? `https://api.github.com/orgs/${encodeURIComponent(handle)}`
      : `https://api.github.com/users/${encodeURIComponent(handle)}`;
    const headers: Record<string, string> = {
      Accept: "application/vnd.github+json",
      "User-Agent": "SentinelOSINT/1.0",
    };
    if (env.GITHUB_TOKEN) {
      headers["Authorization"] = `Bearer ${env.GITHUB_TOKEN}`;
    }
    const res = await fetchImpl(apiUrl, { headers, signal: combineAbortSignals(signal, 7_000) });
    if (res.status === 404) return { platform: "GitHub", state: "not_found", apiUrl };
    if (res.status === 403 || res.status === 429) {
      return {
        platform: "GitHub",
        state: "rate_limited",
        apiUrl,
        errorMessage: "GitHub REST API rate limit reached (configure GITHUB_TOKEN for 5,000 req/hr).",
      };
    }
    if (!res.ok) return { platform: "GitHub", state: "error", apiUrl, errorMessage: `HTTP ${res.status}` };
    const raw = await res.text();
    const data = JSON.parse(raw) as Record<string, unknown>;
    const rawBlog = typeof data.blog === "string" ? data.blog.trim() : "";
    const normalizedBlogCandidate =
      rawBlog.length > 0
        ? /^https?:\/\//i.test(rawBlog)
          ? rawBlog
          : !rawBlog.includes(":") && rawBlog.includes(".")
            ? `https://${rawBlog}`
            : null
        : null;
    const blog = sanitizeExternalHref(normalizedBlogCandidate);
    return {
      platform: "GitHub",
      state: "found",
      apiUrl,
      profileUrl: sanitizeExternalHref(String(data.html_url ?? "")) ?? `https://github.com/${handle}`,
      displayName: sanitizeUntrustedText(data.name ?? data.login ?? handle, 120),
      bio: sanitizeUntrustedText(data.bio ?? data.description ?? "", 300),
      createdAt: typeof data.created_at === "string" ? data.created_at : undefined,
      externalLinks: blog ? [blog] : [],
      rawPayload: raw,
    };
  }

  async function probeGitLab(handle: string, signal?: AbortSignal): Promise<PlatformProbeResult> {
    const apiUrl = `https://gitlab.com/api/v4/users?username=${encodeURIComponent(handle)}`;
    const res = await fetchImpl(apiUrl, {
      headers: { Accept: "application/json", "User-Agent": "SentinelOSINT/1.0" },
      signal: combineAbortSignals(signal, 7_000),
    });
    if (res.status === 429) return { platform: "GitLab", state: "rate_limited", apiUrl };
    if (!res.ok) return { platform: "GitLab", state: "error", apiUrl, errorMessage: `HTTP ${res.status}` };
    const raw = await res.text();
    const arr = JSON.parse(raw) as Array<Record<string, unknown>>;
    if (!Array.isArray(arr) || arr.length === 0) {
      return { platform: "GitLab", state: "not_found", apiUrl };
    }
    const u = arr[0];
    return {
      platform: "GitLab",
      state: "found",
      apiUrl,
      profileUrl: sanitizeExternalHref(String(u.web_url ?? "")) ?? `https://gitlab.com/${handle}`,
      displayName: sanitizeUntrustedText(u.name ?? u.username ?? handle, 120),
      rawPayload: raw,
    };
  }

  async function probeKeybase(handle: string, signal?: AbortSignal): Promise<PlatformProbeResult> {
    const apiUrl = `https://keybase.io/_/api/1.0/user/lookup.json?usernames=${encodeURIComponent(handle)}`;
    const res = await fetchImpl(apiUrl, {
      headers: { Accept: "application/json" },
      signal: combineAbortSignals(signal, 7_000),
    });
    if (res.status === 429) return { platform: "Keybase", state: "rate_limited", apiUrl };
    if (!res.ok) return { platform: "Keybase", state: "error", apiUrl, errorMessage: `HTTP ${res.status}` };
    const raw = await res.text();
    const data = JSON.parse(raw) as { them?: Array<Record<string, unknown> | null> };
    const them = data.them?.[0];
    if (!them) return { platform: "Keybase", state: "not_found", apiUrl };
    const profile = (them.profile ?? {}) as Record<string, unknown>;
    return {
      platform: "Keybase",
      state: "found",
      apiUrl,
      profileUrl: `https://keybase.io/${encodeURIComponent(handle)}`,
      displayName: sanitizeUntrustedText(profile.full_name ?? handle, 120),
      bio: sanitizeUntrustedText(profile.bio ?? "", 300),
      rawPayload: raw,
    };
  }

  async function probeHackerNews(handle: string, signal?: AbortSignal): Promise<PlatformProbeResult> {
    const apiUrl = `https://hacker-news.firebaseio.com/v0/user/${encodeURIComponent(handle)}.json`;
    const res = await fetchImpl(apiUrl, {
      headers: { Accept: "application/json" },
      signal: combineAbortSignals(signal, 7_000),
    });
    if (!res.ok) return { platform: "HackerNews", state: "error", apiUrl, errorMessage: `HTTP ${res.status}` };
    const raw = await res.text();
    if (!raw || raw.trim() === "null") {
      return { platform: "HackerNews", state: "not_found", apiUrl };
    }
    const data = JSON.parse(raw) as { id?: string; created?: number; about?: string; karma?: number };
    if (!data?.id) return { platform: "HackerNews", state: "not_found", apiUrl };
    return {
      platform: "HackerNews",
      state: "found",
      apiUrl,
      profileUrl: `https://news.ycombinator.com/user?id=${encodeURIComponent(data.id)}`,
      displayName: sanitizeUntrustedText(data.id, 80),
      bio: sanitizeUntrustedText(data.about ?? `Karma: ${data.karma ?? 0}`, 300),
      createdAt: data.created ? new Date(data.created * 1000).toISOString() : undefined,
      rawPayload: raw,
    };
  }

  return {
    id: "public-profiles",
    name: "Official Public Developer & Identity Profile APIs",
    category: "Social, Username & Organization Public Presence",
    supportedTypes: ["username", "organization"],
    requiresApiKey: false,
    apiKeyEnvVars: ["GITHUB_TOKEN"],
    freeTierAvailable: true,
    commercialNote: "Queries permitted public REST APIs (GitHub, GitLab, Keybase, HackerNews). Optional GITHUB_TOKEN raises rate limits.",
    dataSentDisclosure: "Sends target handle to official public APIs of GitHub, GitLab, Keybase, and HackerNews.",
    isExternalSubmission: true,

    isConfigured() {
      return true;
    },

    validateInput(input: unknown): string {
      if (typeof input !== "string" || !input.trim()) {
        throw new Error("Expected username or organization handle");
      }
      return input.trim();
    },

    async execute(input: string, context: InvestigationContext): Promise<ProviderResult> {
      const started = Date.now();
      const nowIso = new Date().toISOString();

      try {
        const isOrg = context.targetType === "organization";
        const handle = isOrg
          ? validateAndNormalizeOrganization(input).toLowerCase().replace(/[^a-z0-9-]/g, "-").replace(/-+/g, "-").replace(/^-|-$/g, "")
          : validateAndNormalizeUsername(input);

        if (!handle || handle.length < 2) {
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
            durationMs: Date.now() - started,
            errors: [],
            confidence: "unverified",
            sensitivity: "public",
          };
        }

        const probes = isOrg
          ? [probeGitHub(handle, true, context.signal)]
          : [
              probeGitHub(handle, false, context.signal),
              probeGitLab(handle, context.signal),
              probeKeybase(handle, context.signal),
              probeHackerNews(handle, context.signal),
            ];

        const settled = await Promise.allSettled(probes);
        const results: PlatformProbeResult[] = settled.map((s, idx) =>
          s.status === "fulfilled"
            ? s.value
            : {
                platform: `Platform-${idx}`,
                state: "error",
                apiUrl: "",
                errorMessage: (s.reason as Error)?.message ?? "Request failed",
              }
        );

        const found = results.filter((r) => r.state === "found");
        const notFound = results.filter((r) => r.state === "not_found");
        const rateLimited = results.filter((r) => r.state === "rate_limited");
        const errored = results.filter((r) => r.state === "error");

        const findings: NormalizedFinding[] = [];
        const entities: ExtractedEntity[] = [];
        const relationships: ExtractedRelationship[] = [];
        const sources: SourceCitation[] = [];
        const errors: ProviderErrorDetail[] = [];

        for (const rl of rateLimited) {
          errors.push({
            code: `${rl.platform.toUpperCase()}_RATE_LIMITED`,
            message: rl.errorMessage ?? `${rl.platform} public API rate limited.`,
          });
        }
        for (const er of errored) {
          errors.push({
            code: `${er.platform.toUpperCase()}_ERROR`,
            message: `${er.platform} lookup error: ${er.errorMessage ?? "unknown"} (not treated as negative result).`,
          });
        }

        // SOC-01: Availability / Presence summary (strictly distinguishes not_found vs error!)
        findings.push({
          providerId: this.id,
          module: isOrg ? "organization" : "social",
          featureCode: isOrg ? "ORG-04" : "SOC-01",
          category: "Public Handle Presence Matrix",
          title: `Handle '${handle}': ${found.length} confirmed public profile(s), ${notFound.length} unregistered, ${rateLimited.length + errored.length} inconclusive`,
          summary:
            "IMPORTANT SAFEGUARD: Matching handle strings across independent platforms do NOT prove they belong to the same individual without corroborating cryptographic or cross-linked evidence.",
          severity: "info",
          confidence: found.length > 0 ? "medium" : "high",
          sensitivity: "public",
          attributes: {
            queriedHandle: handle,
            foundPlatforms: found.map((f) => ({ platform: f.platform, url: f.profileUrl })),
            availableOrUnregisteredPlatforms: notFound.map((n) => n.platform),
            inconclusivePlatforms: [...rateLimited, ...errored].map((e) => ({
              platform: e.platform,
              state: e.state,
              reason: e.errorMessage ?? null,
            })),
          },
          observedAt: nowIso,
          queriedAt: nowIso,
          dedupKey: `${isOrg ? "org-04" : "soc-01"}:${handle}`,
        });

        // Individual confirmed public profiles (ID-05, SOC-02, SOC-03, SOC-04, SOC-08)
        for (const item of found) {
          const sourceKey = `profile:${item.platform.toLowerCase()}:${handle}`;
          sources.push({
            key: sourceKey,
            providerId: this.id,
            sourceName: `${item.platform} Official Public API`,
            sourceUrl: item.profileUrl ?? item.apiUrl,
            sourceType: "api_response",
            queriedAt: nowIso,
            observedAt: item.createdAt ?? nowIso,
            citationLabel: `${item.platform} profile ${item.profileUrl ?? handle}`,
            contentHash: item.rawPayload ? sha256Hex(item.rawPayload) : undefined,
          });

          findings.push({
            providerId: this.id,
            module: isOrg ? "organization" : "social",
            featureCode: isOrg ? "SOC-07" : "SOC-02",
            category: `${item.platform} Public Profile`,
            title: `${item.platform}: ${item.displayName || handle}`,
            summary: `${item.profileUrl ?? ""}${item.bio ? ` — "${item.bio}"` : ""}${item.createdAt ? ` (Created: ${item.createdAt})` : ""}`,
            severity: "info",
            confidence: "low", // Unverified identity correlation until corroborated!
            sensitivity: "public",
            attributes: {
              platform: item.platform,
              handle,
              profileUrl: item.profileUrl,
              displayName: item.displayName,
              bio: item.bio ?? null,
              accountCreatedAt: item.createdAt ?? null,
              externalLinks: item.externalLinks ?? [],
              identityDisclaimer: "Public handle match only; person-level attribution is unverified.",
            },
            sourceKey,
            observedAt: item.createdAt ?? nowIso,
            queriedAt: nowIso,
            dedupKey: `profile:${item.platform.toLowerCase()}:${handle}`,
          });

          if (item.profileUrl) {
            entities.push({
              entityType: "public_profile",
              canonicalValue: item.profileUrl,
              label: `${item.platform}: @${handle}`,
              confidence: "low",
              attributes: {
                platform: item.platform,
                displayName: item.displayName,
                createdAt: item.createdAt,
              },
            });

            if (isOrg) {
              relationships.push({
                sourceType: "organization",
                sourceValue: context.canonicalTarget,
                targetType: "public_profile",
                targetValue: item.profileUrl,
                relationshipType: "candidate_public_org_account",
                confidence: "low",
                verificationStatus: "coincidental_match",
                sourceKey,
                observedAt: nowIso,
              });
            }

            for (const extLink of item.externalLinks ?? []) {
              entities.push({
                entityType: "url",
                canonicalValue: extLink,
                label: extLink,
                confidence: "medium",
              });
              relationships.push({
                sourceType: "public_profile",
                sourceValue: item.profileUrl,
                targetType: "url",
                targetValue: extLink,
                relationshipType: "declares_external_url",
                confidence: "confirmed",
                sourceKey,
                observedAt: nowIso,
              });
            }
          }
        }

        const status =
          found.length === 0 && notFound.length === 0 && rateLimited.length > 0
            ? "rate_limited"
            : found.length === 0 && notFound.length === 0 && errored.length > 0
              ? "failed"
              : errors.length > 0
                ? "partial"
                : "completed";

        return {
          providerId: this.id,
          providerName: this.name,
          status,
          findings,
          entities,
          relationships,
          sources,
          observedAt: nowIso,
          queriedAt: nowIso,
          durationMs: Date.now() - started,
          errors,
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
          errors: [{ code: "PUBLIC_PROFILES_ERROR", message: (err as Error).message }],
          confidence: "unverified",
          sensitivity: "public",
        };
      }
    },
  };
}

export const publicProfilesProvider = createPublicProfilesProvider();
