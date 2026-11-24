import disposableDomains from "disposable-email-domains";
import { sha256Hex } from "@/lib/auth/crypto";
import {
  validateAndNormalizeDomain,
  validateAndNormalizeEmail,
  validateAndNormalizeHash,
  validateAndNormalizeIp,
  validateAndNormalizePhone,
} from "@/lib/providers/validators";
import type {
  InvestigationContext,
  NormalizedFinding,
  ExtractedEntity,
  OsintProvider,
  ProviderResult,
} from "@/lib/providers/types";

const disposableSet = new Set<string>(disposableDomains as string[]);

const REGION_DISPLAY =
  typeof Intl !== "undefined" && typeof Intl.DisplayNames !== "undefined"
    ? new Intl.DisplayNames(["en"], { type: "region" })
    : null;

export const localIdentityProvider: OsintProvider<string> = {
  id: "local-identity",
  name: "Local Syntax, IDN, Disposable Email & ITU Numbering Validator",
  category: "Identity & Core Validation",
  supportedTypes: ["email", "phone", "domain", "ip", "hash"],
  requiresApiKey: false,
  apiKeyEnvVars: [],
  freeTierAvailable: true,
  commercialNote: "Open-source local deterministic validation & ITU numbering plan metadata.",
  dataSentDisclosure: "Zero external transmission. Evaluated 100% locally in memory.",
  isExternalSubmission: false,

  isConfigured() {
    return true;
  },

  validateInput(input: unknown): string {
    if (typeof input !== "string" || !input.trim()) {
      throw new Error("Expected non-empty target string");
    }
    return input.trim();
  },

  async execute(input: string, context: InvestigationContext): Promise<ProviderResult> {
    const started = Date.now();
    const nowIso = new Date().toISOString();
    const findings: NormalizedFinding[] = [];
    const entities: ExtractedEntity[] = [];
    const sourceKey = `local-identity:${sha256Hex(`${context.targetType}:${input}`).slice(0, 12)}`;

    try {
      if (context.targetType === "email") {
        const emailInfo = validateAndNormalizeEmail(input);
        const isDisposable = disposableSet.has(emailInfo.domain);

        entities.push(
          {
            entityType: "email",
            canonicalValue: emailInfo.normalizedEmail,
            label: emailInfo.normalizedEmail,
            confidence: "confirmed",
            attributes: { localPart: emailInfo.localPart, domain: emailInfo.domain },
          },
          {
            entityType: "domain",
            canonicalValue: emailInfo.domain,
            label: emailInfo.unicodeDomain,
            confidence: "confirmed",
          }
        );

        findings.push({
          providerId: this.id,
          module: "identity",
          featureCode: "ID-01",
          category: "Email Syntax & Normalization",
          title: `Valid RFC 5322 email syntax (${emailInfo.normalizedEmail})`,
          summary: `Local-part '${emailInfo.localPart}' and domain '${emailInfo.domain}' pass RFC 5322 & IDN punycode validation.`,
          severity: "info",
          confidence: "confirmed",
          sensitivity: "public",
          attributes: {
            normalizedEmail: emailInfo.normalizedEmail,
            localPart: emailInfo.localPart,
            asciiDomain: emailInfo.domain,
            unicodeDomain: emailInfo.unicodeDomain,
          },
          sourceKey,
          observedAt: nowIso,
          queriedAt: nowIso,
          dedupKey: `id-01:${emailInfo.normalizedEmail}`,
        });

        findings.push({
          providerId: this.id,
          module: "identity",
          featureCode: "ID-03",
          category: "Disposable Email Classification",
          title: isDisposable
            ? `Disposable/ephemeral email provider detected (${emailInfo.domain})`
            : `Domain not listed in disposable email dataset (${emailInfo.domain})`,
          summary: isDisposable
            ? `Domain '${emailInfo.domain}' matches the maintained disposable/throwaway email provider dataset (${disposableSet.size.toLocaleString()} domains).`
            : `Domain '${emailInfo.domain}' does not appear in the maintained disposable email provider dataset (${disposableSet.size.toLocaleString()} domains).`,
          severity: isDisposable ? "medium" : "info",
          confidence: isDisposable ? "confirmed" : "high",
          sensitivity: "public",
          attributes: {
            domain: emailInfo.domain,
            isDisposable,
            datasetSize: disposableSet.size,
          },
          sourceKey,
          observedAt: nowIso,
          queriedAt: nowIso,
          dedupKey: `id-03:${emailInfo.domain}`,
        });
      } else if (context.targetType === "phone") {
        const phone = validateAndNormalizePhone(input);
        const countryName =
          phone.countryCode && REGION_DISPLAY
            ? REGION_DISPLAY.of(phone.countryCode) ?? phone.countryCode
            : phone.countryCode ?? "Unknown";

        entities.push({
          entityType: "phone",
          canonicalValue: phone.e164,
          label: phone.international,
          confidence: "confirmed",
          attributes: {
            countryCode: phone.countryCode,
            callingCode: phone.callingCode,
          },
        });

        findings.push({
          providerId: this.id,
          module: "identity",
          featureCode: "ID-07",
          category: "Phone Format Validation",
          title: phone.isValid
            ? `Valid ITU-T E.164 phone format (${phone.e164})`
            : `Possible but non-standard phone length (${phone.e164})`,
          summary: `Formatted internationally as ${phone.international}. Strict line-assignment or private subscriber checks are intentionally not performed.`,
          severity: phone.isValid ? "info" : "low",
          confidence: "confirmed",
          sensitivity: "public",
          attributes: {
            e164: phone.e164,
            international: phone.international,
            national: phone.national,
            isValid: phone.isValid,
            isPossible: phone.isPossible,
          },
          sourceKey,
          observedAt: nowIso,
          queriedAt: nowIso,
          dedupKey: `id-07:${phone.e164}`,
        });

        findings.push({
          providerId: this.id,
          module: "identity",
          featureCode: "ID-08",
          category: "Phone Numbering Plan Metadata",
          title: `Country/Region Allocation: ${countryName} (${phone.callingCode})`,
          summary: `ITU numbering plan indicates region '${countryName}' (${phone.countryCode ?? "N/A"}), calling prefix ${phone.callingCode}, numbering range type '${phone.type ?? "UNKNOWN_OR_FIXED_MOBILE"}'. Reflects numbering plan allocation only (does not reveal subscriber identity or carrier porting).`,
          severity: "info",
          confidence: "high",
          sensitivity: "public",
          attributes: {
            countryCode: phone.countryCode ?? null,
            countryName,
            callingCode: phone.callingCode,
            numberingType: phone.type ?? "FIXED_LINE_OR_MOBILE",
            privacyNotice: "No carrier HLR or subscriber lookup performed.",
          },
          sourceKey,
          observedAt: nowIso,
          queriedAt: nowIso,
          dedupKey: `id-08:${phone.e164}`,
        });
      } else if (context.targetType === "domain") {
        const d = validateAndNormalizeDomain(input);
        entities.push({
          entityType: "domain",
          canonicalValue: d.asciiDomain,
          label: d.unicodeDomain,
          confidence: "confirmed",
          attributes: d,
        });
        findings.push({
          providerId: this.id,
          module: "domain",
          featureCode: "DOM-01",
          category: "Domain Normalization",
          title: `Canonical Domain: ${d.asciiDomain}`,
          summary: d.isIdn
            ? `Internationalized domain normalized via UTS#46 Punycode: '${d.unicodeDomain}' -> '${d.asciiDomain}'.`
            : `Domain '${d.asciiDomain}' (TLD '.${d.tld}') validated and canonicalized.`,
          severity: d.isIdn ? "low" : "info",
          confidence: "confirmed",
          sensitivity: "public",
          attributes: d,
          sourceKey,
          observedAt: nowIso,
          queriedAt: nowIso,
          dedupKey: `dom-01:${d.asciiDomain}`,
        });
      } else if (context.targetType === "ip") {
        const ip = validateAndNormalizeIp(input);
        entities.push({
          entityType: "ip",
          canonicalValue: ip.normalizedIp,
          label: ip.normalizedIp,
          confidence: "confirmed",
          attributes: ip,
        });
        findings.push({
          providerId: this.id,
          module: "network",
          featureCode: "NET-01",
          category: "IP Validation",
          title: `Valid Public IPv${ip.version} Address (${ip.normalizedIp})`,
          summary: `Canonical IPv${ip.version} address '${ip.normalizedIp}' verified as globally routable unicast space.`,
          severity: "info",
          confidence: "confirmed",
          sensitivity: "public",
          attributes: ip,
          sourceKey,
          observedAt: nowIso,
          queriedAt: nowIso,
          dedupKey: `net-01:${ip.normalizedIp}`,
        });
      } else if (context.targetType === "hash") {
        const h = validateAndNormalizeHash(input);
        entities.push({
          entityType: "file_hash",
          canonicalValue: h.normalizedHash,
          label: `${h.algorithm.toUpperCase()}: ${h.normalizedHash.slice(0, 16)}…`,
          confidence: "confirmed",
          attributes: h,
        });
        findings.push({
          providerId: this.id,
          module: "threat",
          featureCode: "THR-01",
          category: "Cryptographic Digest Syntax",
          title: `Valid ${h.algorithm.toUpperCase()} Digest`,
          summary: `Normalized ${h.algorithm.toUpperCase()} hexadecimal digest (${h.normalizedHash.length * 4}-bit). Syntax validity alone does not indicate safety or malice.`,
          severity: "info",
          confidence: "confirmed",
          sensitivity: "public",
          attributes: h,
          sourceKey,
          observedAt: nowIso,
          queriedAt: nowIso,
          dedupKey: `hash-syntax:${h.normalizedHash}`,
        });
      }

      return {
        providerId: this.id,
        providerName: this.name,
        status: "completed",
        findings,
        entities,
        relationships:
          context.targetType === "email" && entities.length === 2
            ? [
                {
                  sourceType: "email",
                  sourceValue: entities[0].canonicalValue,
                  targetType: "domain",
                  targetValue: entities[1].canonicalValue,
                  relationshipType: "email_hosted_at_domain",
                  confidence: "confirmed",
                  sourceKey,
                  observedAt: nowIso,
                },
              ]
            : [],
        sources: [
          {
            key: sourceKey,
            providerId: this.id,
            sourceName: "Sentinel Local Deterministic Validator & ITU/Disposable Datasets",
            sourceType: "local_analysis",
            queriedAt: nowIso,
            observedAt: nowIso,
            citationLabel: "Local RFC 5322 / UTS#46 / libphonenumber-js / disposable-email-domains",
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
        errors: [{ code: "VALIDATION_ERROR", message: (err as Error).message }],
        confidence: "unverified",
        sensitivity: "public",
      };
    }
  },
};
