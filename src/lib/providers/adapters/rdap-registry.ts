import { sha256Hex } from "@/lib/auth/crypto";
import { sanitizeUntrustedText } from "@/lib/security/sanitize";
import { combineAbortSignals } from "@/lib/utils";
import { validateAndNormalizeDomain, validateAndNormalizeIp } from "@/lib/providers/validators";
import type {
  ExtractedEntity,
  ExtractedRelationship,
  InvestigationContext,
  NormalizedFinding,
  OsintProvider,
  ProviderResult,
} from "@/lib/providers/types";

interface RdapEvent {
  eventAction?: string;
  eventDate?: string;
}

interface RdapEntity {
  handle?: string;
  roles?: string[];
  vcardArray?: [string, Array<[string, Record<string, unknown>, string, unknown]>];
}

interface RdapPayload {
  handle?: string;
  ldhName?: string;
  name?: string;
  type?: string;
  ipVersion?: string;
  startAddress?: string;
  endAddress?: string;
  country?: string;
  status?: string[];
  events?: RdapEvent[];
  nameservers?: Array<{ ldhName?: string }>;
  cidr0_cidrs?: Array<{ v4prefix?: string; v6prefix?: string; length?: number }>;
  entities?: RdapEntity[];
}

function extractVcardFn(entity: RdapEntity): string | null {
  const rows = entity.vcardArray?.[1];
  if (!Array.isArray(rows)) return null;
  for (const row of rows) {
    if (Array.isArray(row) && row[0] === "fn" && typeof row[3] === "string") {
      return sanitizeUntrustedText(row[3], 200);
    }
  }
  return null;
}

let cachedDnsBootstrap: Map<string, string> | null = null;
let cachedDnsBootstrapAt = 0;

async function resolveAuthoritativeDomainRdapUrl(
  asciiDomain: string,
  tld: string,
  fetchImpl: typeof fetch,
  signal?: AbortSignal
): Promise<string> {
  const now = Date.now();
  if (!cachedDnsBootstrap || now - cachedDnsBootstrapAt > 86_400_000) {
    const bootRes = await fetchImpl("https://data.iana.org/rdap/dns.json", {
      headers: { Accept: "application/json", "User-Agent": "SentinelOSINT/1.0" },
      signal: combineAbortSignals(signal, 8_000),
    });
    if (bootRes.ok) {
      const bootJson = (await bootRes.json()) as {
        services?: Array<[string[], string[]]>;
      };
      const map = new Map<string, string>();
      for (const entry of bootJson.services ?? []) {
        const [tlds, urls] = entry;
        const httpsUrl = urls?.find((u) => u.startsWith("https://")) ?? urls?.[0];
        if (httpsUrl && Array.isArray(tlds)) {
          const base = httpsUrl.endsWith("/") ? httpsUrl : `${httpsUrl}/`;
          for (const t of tlds) {
            map.set(t.toLowerCase(), base);
          }
        }
      }
      cachedDnsBootstrap = map;
      cachedDnsBootstrapAt = now;
    }
  }

  const base = cachedDnsBootstrap?.get(tld.toLowerCase()) ?? "https://rdap.iana.org/";
  return `${base}domain/${encodeURIComponent(asciiDomain)}`;
}

export function createRdapRegistryProvider(fetchImpl: typeof fetch = fetch): OsintProvider<string> {
  return {
    id: "rdap-registry",
    name: "IETF RDAP Authoritative Registration Lookup",
    category: "Registration & Allocation Intelligence",
    supportedTypes: ["domain", "ip"],
    requiresApiKey: false,
    apiKeyEnvVars: [],
    freeTierAvailable: true,
    commercialNote: "Standards-based RFC 9083 / RFC 9224 RDAP via official IANA & RIR bootstrap.",
    dataSentDisclosure: "Queries official IANA RDAP bootstrap (data.iana.org) and authoritative TLD/RIR RDAP servers.",
    isExternalSubmission: true,

    isConfigured() {
      return true;
    },

    validateInput(input: unknown): string {
      if (typeof input !== "string" || !input.trim()) {
        throw new Error("Expected domain or public IP");
      }
      return input.trim();
    },

    async execute(input: string, context: InvestigationContext): Promise<ProviderResult> {
      const started = Date.now();
      const nowIso = new Date().toISOString();

      try {
        let endpointUrl: string;
        if (context.targetType === "domain") {
          const dom = validateAndNormalizeDomain(input);
          endpointUrl = await resolveAuthoritativeDomainRdapUrl(
            dom.asciiDomain,
            dom.tld,
            fetchImpl,
            context.signal
          );
        } else {
          const ip = validateAndNormalizeIp(input);
          endpointUrl = `https://rdap.arin.net/registry/ip/${encodeURIComponent(ip.normalizedIp)}`;
        }

        const res = await fetchImpl(endpointUrl, {
          method: "GET",
          headers: {
            Accept: "application/rdap+json, application/json",
            "User-Agent": "SentinelOSINT/1.0",
          },
          redirect: "follow",
          signal: combineAbortSignals(context.signal, 10_000),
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
            errors: [{ code: "RDAP_RATE_LIMITED", message: "RDAP server returned HTTP 429 Too Many Requests." }],
            confidence: "unverified",
            sensitivity: "public",
          };
        }

        if (res.status === 404) {
          return {
            providerId: this.id,
            providerName: this.name,
            status: "completed",
            findings: [
              {
                providerId: this.id,
                module: context.targetType === "domain" ? "domain" : "network",
                featureCode: context.targetType === "domain" ? "DOM-04" : "NET-02",
                category: "RDAP Registration",
                title: `No RDAP registration record found for ${context.canonicalTarget}`,
                summary:
                  "IANA RDAP bootstrap or authoritative registry returned 404 (unregistered or TLD lacks RDAP bootstrap).",
                severity: "info",
                confidence: "high",
                sensitivity: "public",
                attributes: { target: context.canonicalTarget, rdapFound: false },
                observedAt: nowIso,
                queriedAt: nowIso,
                dedupKey: `rdap-404:${context.canonicalTarget}`,
              },
            ],
            entities: [],
            relationships: [],
            sources: [],
            observedAt: nowIso,
            queriedAt: nowIso,
            durationMs: Date.now() - started,
            errors: [],
            confidence: "high",
            sensitivity: "public",
          };
        }

        if (!res.ok) {
          throw new Error(`RDAP returned HTTP ${res.status}`);
        }

        const rawText = await res.text();
        const data = JSON.parse(rawText) as RdapPayload;
        const sourceKey = `rdap:${context.canonicalTarget}`;

        const events: Record<string, string> = {};
        for (const ev of data.events ?? []) {
          if (ev.eventAction && ev.eventDate) {
            events[sanitizeUntrustedText(ev.eventAction, 64)] = sanitizeUntrustedText(ev.eventDate, 64);
          }
        }

        const roleEntities = (data.entities ?? []).map((ent) => ({
          handle: sanitizeUntrustedText(ent.handle ?? "", 80),
          roles: (ent.roles ?? []).map((r) => sanitizeUntrustedText(r, 40)),
          organizationOrName: extractVcardFn(ent),
        }));

        const findings: NormalizedFinding[] = [];
        const entities: ExtractedEntity[] = [];
        const relationships: ExtractedRelationship[] = [];

        if (context.targetType === "domain") {
          const registrar = roleEntities.find((e) => e.roles.includes("registrar"));
          const nameservers = (data.nameservers ?? [])
            .map((n) => sanitizeUntrustedText(n.ldhName ?? "", 253).toLowerCase())
            .filter(Boolean);

          findings.push({
            providerId: this.id,
            module: "domain",
            featureCode: "DOM-04",
            category: "RDAP Domain Registration",
            title: `RDAP Registration: ${registrar?.organizationOrName || registrar?.handle || "Authoritative Registry Record"}`,
            summary: `Registered: ${events["registration"] ?? "N/A"} | Expiration: ${events["expiration"] ?? "N/A"} | Status: ${(data.status ?? []).join(", ") || "N/A"}.`,
            severity: "info",
            confidence: "confirmed",
            sensitivity: "public",
            attributes: {
              domain: context.canonicalTarget,
              handle: sanitizeUntrustedText(data.handle ?? "", 100),
              registrar: registrar?.organizationOrName ?? registrar?.handle ?? null,
              status: (data.status ?? []).map((s) => sanitizeUntrustedText(s, 64)),
              events,
              nameservers,
            },
            sourceKey,
            observedAt: events["last changed"] ?? nowIso,
            queriedAt: nowIso,
            dedupKey: `dom-04:${context.canonicalTarget}`,
          });

          if (registrar?.organizationOrName) {
            entities.push({
              entityType: "organization",
              canonicalValue: registrar.organizationOrName,
              label: registrar.organizationOrName,
              confidence: "confirmed",
              attributes: { role: "registrar" },
            });
            relationships.push({
              sourceType: "domain",
              sourceValue: context.canonicalTarget,
              targetType: "organization",
              targetValue: registrar.organizationOrName,
              relationshipType: "registered_via_registrar",
              confidence: "confirmed",
              sourceKey,
              observedAt: nowIso,
            });
          }
        } else {
          // IP allocation, CIDR range, and network owner (NET-02, NET-04, NET-08)
          const cidrs = (data.cidr0_cidrs ?? [])
            .map((c) => {
              const prefix = c.v4prefix ?? c.v6prefix;
              return prefix && c.length !== undefined ? `${prefix}/${c.length}` : null;
            })
            .filter((v): v is string => Boolean(v));

          const ownerEnt =
            roleEntities.find((e) => e.roles.includes("registrant") && e.organizationOrName) ??
            roleEntities.find((e) => Boolean(e.organizationOrName));
          const netName = sanitizeUntrustedText(data.name ?? "", 120);
          const ownerLabel = ownerEnt?.organizationOrName || netName || data.handle || "Unknown RIR Holder";

          findings.push(
            {
              providerId: this.id,
              module: "network",
              featureCode: "NET-02",
              category: "RIR IP Allocation",
              title: `RIR Allocation: ${netName || data.handle || context.canonicalTarget}`,
              summary: `Range: ${data.startAddress ?? "?"} – ${data.endAddress ?? "?"} (${cidrs.join(", ") || "block"}) | Country code: ${data.country ?? "N/A"}.`,
              severity: "info",
              confidence: "confirmed",
              sensitivity: "public",
              attributes: {
                ip: context.canonicalTarget,
                handle: sanitizeUntrustedText(data.handle ?? "", 100),
                networkName: netName,
                allocationType: sanitizeUntrustedText(data.type ?? "", 64),
                startAddress: data.startAddress ?? null,
                endAddress: data.endAddress ?? null,
                cidrs,
                country: data.country ?? null,
                events,
              },
              sourceKey,
              observedAt: events["last changed"] ?? nowIso,
              queriedAt: nowIso,
              dedupKey: `net-02:${context.canonicalTarget}`,
            },
            {
              providerId: this.id,
              module: "network",
              featureCode: "NET-04",
              category: "Network Owner / Registrant",
              title: `Network Holder: ${ownerLabel}`,
              summary: `Authoritative RIR record attributes block '${netName || data.handle || context.canonicalTarget}' to '${ownerLabel}'. Reflects infrastructure registrant, not end-user identity.`,
              severity: "info",
              confidence: "confirmed",
              sensitivity: "public",
              attributes: {
                ownerName: ownerLabel,
                entities: roleEntities,
              },
              sourceKey,
              observedAt: nowIso,
              queriedAt: nowIso,
              dedupKey: `net-04:${context.canonicalTarget}`,
            }
          );

          if (cidrs.length > 0) {
            findings.push({
              providerId: this.id,
              module: "network",
              featureCode: "NET-08",
              category: "Public Network-Range Metadata",
              title: `CIDR Block(s): ${cidrs.join(", ")}`,
              summary: `Registered RIR CIDR allocation block(s) covering ${context.canonicalTarget}: ${cidrs.join(", ")}.`,
              severity: "info",
              confidence: "confirmed",
              sensitivity: "public",
              attributes: { cidrs, startAddress: data.startAddress, endAddress: data.endAddress },
              sourceKey,
              observedAt: nowIso,
              queriedAt: nowIso,
              dedupKey: `net-08-rdap:${context.canonicalTarget}`,
            });
          }

          if (ownerLabel && ownerLabel !== "Unknown RIR Holder") {
            entities.push({
              entityType: "organization",
              canonicalValue: ownerLabel,
              label: ownerLabel,
              confidence: "confirmed",
              attributes: { country: data.country ?? null, handle: data.handle ?? null },
            });
            relationships.push({
              sourceType: "ip",
              sourceValue: context.canonicalTarget,
              targetType: "organization",
              targetValue: ownerLabel,
              relationshipType: "allocated_to_organization",
              confidence: "confirmed",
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
              sourceName: "Authoritative RDAP Server",
              sourceUrl: res.url || endpointUrl,
              sourceType: "rdap_record",
              queriedAt: nowIso,
              observedAt: events["last changed"] ?? nowIso,
              citationLabel: `RFC 9083 RDAP response (${res.url || endpointUrl})`,
              contentHash: sha256Hex(rawText),
            },
          ],
          observedAt: events["last changed"] ?? nowIso,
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
          errors: [{ code: "RDAP_FAILED", message: (err as Error).message }],
          confidence: "unverified",
          sensitivity: "public",
        };
      }
    },
  };
}

export const rdapRegistryProvider = createRdapRegistryProvider();
