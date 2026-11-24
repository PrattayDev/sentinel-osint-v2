import ipaddr from "ipaddr.js";
import { sha256Hex } from "@/lib/auth/crypto";
import { sanitizeUntrustedText } from "@/lib/security/sanitize";
import { combineAbortSignals } from "@/lib/utils";
import {
  validateAndNormalizeDomain,
  validateAndNormalizeEmail,
  validateAndNormalizeIp,
} from "@/lib/providers/validators";
import type {
  ExtractedEntity,
  ExtractedRelationship,
  InvestigationContext,
  NormalizedFinding,
  OsintProvider,
  ProviderResult,
  SourceCitation,
} from "@/lib/providers/types";

interface DohAnswer {
  name: string;
  type: number;
  TTL: number;
  data: string;
}

interface DohJsonResponse {
  Status: number;
  AD?: boolean;
  Answer?: DohAnswer[];
}

function ipToReverseArpa(ipStr: string): string {
  const parsed = ipaddr.parse(ipStr);
  if (parsed.kind() === "ipv4") {
    return `${(parsed as ipaddr.IPv4).octets.slice().reverse().join(".")}.in-addr.arpa`;
  }
  const bytes = (parsed as ipaddr.IPv6).toByteArray();
  const nibbles: string[] = [];
  for (const b of bytes) {
    nibbles.push(((b >> 4) & 0x0f).toString(16));
    nibbles.push((b & 0x0f).toString(16));
  }
  return `${nibbles.reverse().join(".")}.ip6.arpa`;
}

export function createCloudflareDohProvider(fetchImpl: typeof fetch = fetch): OsintProvider<string> {
  async function queryDoh(name: string, rrType: string, signal?: AbortSignal): Promise<DohJsonResponse> {
    const url = `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${encodeURIComponent(rrType)}&do=true`;
    const res = await fetchImpl(url, {
      method: "GET",
      headers: { Accept: "application/dns-json" },
      signal: combineAbortSignals(signal, 7_000),
    });
    if (res.status === 429) {
      const err = new Error("DNS-over-HTTPS rate limit exceeded");
      (err as Error & { code?: string }).code = "RATE_LIMITED";
      throw err;
    }
    if (!res.ok) {
      throw new Error(`DoH query failed (${res.status}) for ${name} ${rrType}`);
    }
    return (await res.json()) as DohJsonResponse;
  }

  return {
    id: "cloudflare-doh",
    name: "Cloudflare DNS-over-HTTPS (RFC 8484 JSON)",
    category: "Domain, Email & Network DNS",
    supportedTypes: ["domain", "email", "ip"],
    requiresApiKey: false,
    apiKeyEnvVars: [],
    freeTierAvailable: true,
    commercialNote: "Free public DNS-over-HTTPS resolver (1.1.1.1).",
    dataSentDisclosure: "Sends target domain name or reverse-DNS .arpa pointer to cloudflare-dns.com.",
    isExternalSubmission: true,

    isConfigured() {
      return true;
    },

    validateInput(input: unknown): string {
      if (typeof input !== "string" || !input.trim()) {
        throw new Error("Non-empty domain, email, or IP required");
      }
      return input.trim();
    },

    async execute(input: string, context: InvestigationContext): Promise<ProviderResult> {
      const started = Date.now();
      const nowIso = new Date().toISOString();
      const findings: NormalizedFinding[] = [];
      const entities: ExtractedEntity[] = [];
      const relationships: ExtractedRelationship[] = [];
      const sources: SourceCitation[] = [];

      try {
        if (context.targetType === "ip") {
          const ip = validateAndNormalizeIp(input);
          const arpa = ipToReverseArpa(ip.normalizedIp);
          const ptrResp = await queryDoh(arpa, "PTR", context.signal);
          const ptrRecords = (ptrResp.Answer ?? [])
            .map((a) => sanitizeUntrustedText(a.data, 255).replace(/\.$/, ""))
            .filter(Boolean);

          const sourceKey = `doh-ptr:${ip.normalizedIp}`;
          sources.push({
            key: sourceKey,
            providerId: "cloudflare-doh",
            sourceName: "Cloudflare DoH PTR Query",
            sourceUrl: `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(arpa)}&type=PTR`,
            sourceType: "dns_record",
            queriedAt: nowIso,
            observedAt: nowIso,
            citationLabel: `DNS PTR lookup for ${arpa}`,
            contentHash: sha256Hex(JSON.stringify(ptrResp)),
          });

          findings.push({
            providerId: "cloudflare-doh",
            module: "network",
            featureCode: "NET-05",
            category: "Reverse DNS (PTR)",
            title:
              ptrRecords.length > 0
                ? `Reverse DNS: ${ptrRecords.join(", ")}`
                : `No PTR reverse DNS record configured for ${ip.normalizedIp}`,
            summary:
              ptrRecords.length > 0
                ? `IP ${ip.normalizedIp} resolves via ${arpa} to PTR hostname(s): ${ptrRecords.join(", ")}.`
                : `Authoritative reverse DNS zone returned status ${ptrResp.Status} with zero PTR records for ${ip.normalizedIp}.`,
            severity: "info",
            confidence: "confirmed",
            sensitivity: "public",
            attributes: {
              ip: ip.normalizedIp,
              reverseZone: arpa,
              ptrRecords,
              dnssecAuthenticated: Boolean(ptrResp.AD),
            },
            sourceKey,
            observedAt: nowIso,
            queriedAt: nowIso,
            dedupKey: `net-05:${ip.normalizedIp}`,
          });

          for (const host of ptrRecords) {
            entities.push({
              entityType: "domain",
              canonicalValue: host.toLowerCase(),
              label: host.toLowerCase(),
              confidence: "high",
            });
            relationships.push({
              sourceType: "ip",
              sourceValue: ip.normalizedIp,
              targetType: "domain",
              targetValue: host.toLowerCase(),
              relationshipType: "has_reverse_dns",
              confidence: "confirmed",
              sourceKey,
              observedAt: nowIso,
            });
          }

          return {
            providerId: "cloudflare-doh",
            providerName: "Cloudflare DNS-over-HTTPS (RFC 8484 JSON)",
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
        }

        // Domain or Email DNS Intelligence
        const targetDomain =
          context.targetType === "email"
            ? validateAndNormalizeEmail(input).domain
            : validateAndNormalizeDomain(input).asciiDomain;

        const rrTypes = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA", "CAA"] as const;
        const responses = await Promise.allSettled([
          ...rrTypes.map((t) => queryDoh(targetDomain, t, context.signal)),
          queryDoh(`_dmarc.${targetDomain}`, "TXT", context.signal),
          queryDoh(`_mta-sts.${targetDomain}`, "TXT", context.signal),
        ]);

        const recordMap: Record<string, string[]> = {};
        let dnssecAd = false;
        let nxDomain = false;
        let failedCount = 0;

        rrTypes.forEach((rr, idx) => {
          const res = responses[idx];
          if (res.status === "fulfilled") {
            if (res.value.Status === 3) nxDomain = true;
            if (res.value.AD) dnssecAd = true;
            recordMap[rr] = (res.value.Answer ?? []).map((a) =>
              sanitizeUntrustedText(a.data.replace(/^"|"$/g, ""), 1024)
            );
          } else {
            failedCount++;
            recordMap[rr] = [];
          }
        });

        const dmarcRes = responses[rrTypes.length];
        const dmarcTxts =
          dmarcRes.status === "fulfilled"
            ? (dmarcRes.value.Answer ?? []).map((a) =>
                sanitizeUntrustedText(a.data.replace(/^"|"$/g, "").replace(/"\s*"/g, ""), 1024)
              )
            : [];

        const mtaStsRes = responses[rrTypes.length + 1];
        const mtaStsTxts =
          mtaStsRes.status === "fulfilled"
            ? (mtaStsRes.value.Answer ?? []).map((a) =>
                sanitizeUntrustedText(a.data.replace(/^"|"$/g, ""), 512)
              )
            : [];

        if (failedCount === rrTypes.length) {
          return {
            providerId: "cloudflare-doh",
            providerName: "Cloudflare DNS-over-HTTPS (RFC 8484 JSON)",
            status: "failed",
            findings: [],
            entities: [],
            relationships: [],
            sources: [],
            observedAt: nowIso,
            queriedAt: nowIso,
            durationMs: Date.now() - started,
            errors: [{ code: "DOH_UNREACHABLE", message: "All DNS-over-HTTPS queries failed." }],
            confidence: "unverified",
            sensitivity: "public",
          };
        }

        const sourceKey = `doh:${targetDomain}`;
        sources.push({
          key: sourceKey,
          providerId: "cloudflare-doh",
          sourceName: "Cloudflare 1.1.1.1 DNS-over-HTTPS",
          sourceUrl: `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(targetDomain)}`,
          sourceType: "dns_record",
          queriedAt: nowIso,
          observedAt: nowIso,
          citationLabel: `DNS RRset & DMARC queries for ${targetDomain}`,
          contentHash: sha256Hex(JSON.stringify({ recordMap, dmarcTxts, mtaStsTxts })),
        });

        // DOM-02: A / AAAA records & graph links
        const aRecords = (recordMap.A ?? []).filter((v) => ipaddr.isValid(v));
        const aaaaRecords = (recordMap.AAAA ?? []).filter((v) => ipaddr.isValid(v));
        const allIps = [...aRecords, ...aaaaRecords];

        if (context.targetType === "domain") {
          findings.push({
            providerId: "cloudflare-doh",
            module: "domain",
            featureCode: "DOM-02",
            category: "DNS Address Resolution (A / AAAA)",
            title: nxDomain
              ? `NXDOMAIN: ${targetDomain} does not exist in public DNS`
              : `Resolved ${aRecords.length} IPv4 (A) and ${aaaaRecords.length} IPv6 (AAAA) record(s)`,
            summary: nxDomain
              ? `Authoritative DNS returned RCODE 3 (NXDOMAIN) for ${targetDomain}.`
              : allIps.length > 0
                ? `${targetDomain} resolves to: ${allIps.join(", ")}. DNSSEC Authenticated Data (AD): ${dnssecAd ? "Yes" : "No"}.`
                : `${targetDomain} exists in DNS without apex A/AAAA records.`,
            severity: nxDomain ? "low" : "info",
            confidence: "confirmed",
            sensitivity: "public",
            attributes: {
              domain: targetDomain,
              nxDomain,
              dnssecAuthenticated: dnssecAd,
              A: aRecords,
              AAAA: aaaaRecords,
            },
            sourceKey,
            observedAt: nowIso,
            queriedAt: nowIso,
            dedupKey: `dom-02:${targetDomain}`,
          });

          // DOM-03: MX / NS / TXT / CNAME / SOA / CAA
          findings.push({
            providerId: "cloudflare-doh",
            module: "domain",
            featureCode: "DOM-03",
            category: "Authoritative & Mail/Text Records",
            title: `DNS Records: ${recordMap.NS.length} NS, ${recordMap.MX.length} MX, ${recordMap.TXT.length} TXT`,
            summary: `Nameservers: ${recordMap.NS.join(", ") || "None"} | MX: ${recordMap.MX.join(", ") || "None"} | CNAME: ${recordMap.CNAME.join(", ") || "None"}.`,
            severity: "info",
            confidence: "confirmed",
            sensitivity: "public",
            attributes: {
              MX: recordMap.MX,
              NS: recordMap.NS,
              TXT: recordMap.TXT,
              CNAME: recordMap.CNAME,
              SOA: recordMap.SOA,
              CAA: recordMap.CAA,
            },
            sourceKey,
            observedAt: nowIso,
            queriedAt: nowIso,
            dedupKey: `dom-03:${targetDomain}`,
          });
        }

        for (const ip of allIps) {
          entities.push({
            entityType: "ip",
            canonicalValue: ip,
            label: ip,
            confidence: "confirmed",
          });
          relationships.push({
            sourceType: "domain",
            sourceValue: targetDomain,
            targetType: "ip",
            targetValue: ip,
            relationshipType: "resolves_to_ip",
            confidence: "confirmed",
            sourceKey,
            observedAt: nowIso,
          });
        }

        // ID-02, ID-10, DOM-12: MX, SPF, DMARC & Email Security Posture
        const spfRecords = (recordMap.TXT ?? []).filter((t) =>
          t.toLowerCase().includes("v=spf1")
        );
        const dmarcPolicyRecord = dmarcTxts.find((t) =>
          t.toLowerCase().includes("v=dmarc1")
        );
        const dmarcPolicyMatch = dmarcPolicyRecord?.match(/\bp\s*=\s*(none|quarantine|reject)\b/i);
        const dmarcPolicy = dmarcPolicyMatch ? dmarcPolicyMatch[1].toLowerCase() : null;
        const spfStrict = spfRecords.some((s) => s.includes("-all"));
        const spfSoftFail = spfRecords.some((s) => s.includes("~all"));
        const hasMx = (recordMap.MX ?? []).length > 0;

        let postureRating: "strong" | "moderate" | "weak" | "no_mail" = "weak";
        if (!hasMx && spfRecords.some((s) => s.trim() === "v=spf1 -all") && dmarcPolicy === "reject") {
          postureRating = "strong";
        } else if (hasMx && (spfStrict || spfSoftFail) && (dmarcPolicy === "reject" || dmarcPolicy === "quarantine")) {
          postureRating = "strong";
        } else if (spfRecords.length > 0 && dmarcPolicy === "none") {
          postureRating = "moderate";
        } else if (!hasMx && spfRecords.length === 0 && !dmarcPolicy) {
          postureRating = "no_mail";
        }

        const moduleName = context.targetType === "email" ? "identity" : "domain";
        const featureCode = context.targetType === "email" ? "ID-02" : "DOM-12";

        findings.push({
          providerId: "cloudflare-doh",
          module: moduleName,
          featureCode,
          category: "Email Authentication (MX / SPF / DMARC)",
          title: `Mail Auth (${targetDomain}): MX=${recordMap.MX.length}, SPF=${spfRecords.length > 0 ? "Present" : "Missing"}, DMARC=${dmarcPolicy ?? "Missing"}`,
          summary: `SPF: ${spfRecords[0] ?? "Not configured"} | DMARC: ${dmarcPolicyRecord ?? "Not configured"} | MTA-STS: ${mtaStsTxts[0] ?? "Not configured"}.`,
          severity: dmarcPolicy === "reject" || dmarcPolicy === "quarantine" ? "info" : "low",
          confidence: "confirmed",
          sensitivity: "public",
          attributes: {
            domain: targetDomain,
            mxRecords: recordMap.MX,
            spfRecords,
            dmarcRecord: dmarcPolicyRecord ?? null,
            dmarcPolicy,
            mtaStsRecords: mtaStsTxts,
          },
          sourceKey,
          observedAt: nowIso,
          queriedAt: nowIso,
          dedupKey: `${featureCode.toLowerCase()}:${targetDomain}`,
        });

        findings.push({
          providerId: "cloudflare-doh",
          module: "identity",
          featureCode: "ID-10",
          category: "Email Security Posture Summary",
          title: `Email Spoofing Defense Posture: ${postureRating.toUpperCase()} (${targetDomain})`,
          summary:
            postureRating === "strong"
              ? `Domain ${targetDomain} enforces anti-spoofing controls (SPF qualifier + DMARC p=${dmarcPolicy}).`
              : `Domain ${targetDomain} lacks strict DMARC enforcement (current policy: ${dmarcPolicy ?? "unconfigured"}), increasing susceptibility to display/domain spoofing.`,
          severity: postureRating === "weak" ? "medium" : "info",
          confidence: "high",
          sensitivity: "public",
          attributes: {
            domain: targetDomain,
            postureRating,
            hasMx,
            spfStrict,
            spfSoftFail,
            dmarcPolicy,
            hasMtaSts: mtaStsTxts.length > 0,
          },
          sourceKey,
          observedAt: nowIso,
          queriedAt: nowIso,
          dedupKey: `id-10:${targetDomain}`,
        });

        return {
          providerId: "cloudflare-doh",
          providerName: "Cloudflare DNS-over-HTTPS (RFC 8484 JSON)",
          status: failedCount > 0 ? "partial" : "completed",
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
        const code = (err as Error & { code?: string }).code ?? "DOH_ERROR";
        return {
          providerId: "cloudflare-doh",
          providerName: "Cloudflare DNS-over-HTTPS (RFC 8484 JSON)",
          status: code === "RATE_LIMITED" ? "rate_limited" : "failed",
          findings: [],
          entities: [],
          relationships: [],
          sources: [],
          observedAt: nowIso,
          queriedAt: nowIso,
          durationMs: Date.now() - started,
          errors: [{ code, message: (err as Error).message }],
          confidence: "unverified",
          sensitivity: "public",
        };
      }
    },
  };
}

export const cloudflareDohProvider = createCloudflareDohProvider();
