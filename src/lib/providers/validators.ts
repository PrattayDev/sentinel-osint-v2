import { domainToASCII, domainToUnicode } from "node:url";
import ipaddr from "ipaddr.js";
import { parsePhoneNumberFromString } from "libphonenumber-js";
import { isPublicRoutableIp } from "@/lib/security/ssrf-guard";
import type { TargetType } from "@/lib/providers/types";

export class TargetValidationError extends Error {
  public readonly code: string;
  constructor(message: string, code = "INVALID_TARGET") {
    super(message);
    this.name = "TargetValidationError";
    this.code = code;
  }
}

export function validateAndNormalizeDomain(raw: string): {
  asciiDomain: string;
  unicodeDomain: string;
  tld: string;
  isIdn: boolean;
} {
  let cleaned = raw.trim().toLowerCase();
  if (cleaned.endsWith(".")) {
    cleaned = cleaned.slice(0, -1);
  }
  if (!cleaned || cleaned.length > 253 || cleaned.includes("/") || cleaned.includes("@") || cleaned.includes(":")) {
    throw new TargetValidationError("Invalid domain syntax.", "INVALID_DOMAIN");
  }
  if (ipaddr.isValid(cleaned)) {
    throw new TargetValidationError("Input is an IP literal, not a domain name.", "IP_NOT_DOMAIN");
  }

  const ascii = domainToASCII(cleaned);
  if (!ascii || ascii.length > 253 || !ascii.includes(".")) {
    throw new TargetValidationError("Invalid or non-public domain name.", "INVALID_DOMAIN");
  }

  const labels = ascii.split(".");
  for (const label of labels) {
    if (
      !label ||
      label.length > 63 ||
      label.startsWith("-") ||
      label.endsWith("-") ||
      !/^[a-z0-9-]+$/.test(label)
    ) {
      throw new TargetValidationError(`Invalid domain label '${label}'.`, "INVALID_DOMAIN_LABEL");
    }
  }

  const tld = labels[labels.length - 1];
  if (tld.length < 2 || /^\d+$/.test(tld)) {
    throw new TargetValidationError("Invalid top-level domain.", "INVALID_TLD");
  }

  const restrictedSuffixes = ["localhost", "local", "internal", "intranet", "corp", "lan", "arpa"];
  if (restrictedSuffixes.includes(tld)) {
    throw new TargetValidationError(
      `Domain TLD '.${tld}' is reserved/internal and cannot be investigated externally.`,
      "RESTRICTED_DOMAIN_TLD"
    );
  }

  const unicode = domainToUnicode(ascii) || ascii;
  return {
    asciiDomain: ascii,
    unicodeDomain: unicode,
    tld,
    isIdn: ascii !== unicode || ascii.includes("xn--"),
  };
}

export function validateAndNormalizeEmail(raw: string): {
  normalizedEmail: string;
  localPart: string;
  domain: string;
  unicodeDomain: string;
} {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 254) {
    throw new TargetValidationError("Email address must be between 3 and 254 characters.", "INVALID_EMAIL");
  }
  const atIndex = trimmed.lastIndexOf("@");
  if (atIndex <= 0 || atIndex === trimmed.length - 1) {
    throw new TargetValidationError("Invalid email syntax: missing local-part or domain.", "INVALID_EMAIL");
  }
  const localPart = trimmed.slice(0, atIndex);
  const rawDomain = trimmed.slice(atIndex + 1);

  if (
    localPart.length > 64 ||
    localPart.startsWith(".") ||
    localPart.endsWith(".") ||
    localPart.includes("..") ||
    !/^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+$/.test(localPart)
  ) {
    throw new TargetValidationError("Invalid RFC 5322 email local-part syntax.", "INVALID_EMAIL_LOCAL");
  }

  const domainInfo = validateAndNormalizeDomain(rawDomain);
  return {
    normalizedEmail: `${localPart.toLowerCase()}@${domainInfo.asciiDomain}`,
    localPart,
    domain: domainInfo.asciiDomain,
    unicodeDomain: domainInfo.unicodeDomain,
  };
}

export function validateAndNormalizeIp(raw: string): {
  normalizedIp: string;
  version: 4 | 6;
  isPublic: boolean;
  restrictionReason?: string;
} {
  const trimmed = raw.trim().replace(/^\[|\]$/g, "");
  if (!ipaddr.isValid(trimmed)) {
    throw new TargetValidationError("Invalid IPv4 or IPv6 address syntax.", "INVALID_IP");
  }
  const parsed = ipaddr.parse(trimmed);
  const version: 4 | 6 = parsed.kind() === "ipv6" ? 6 : 4;
  const normalizedIp =
    version === 6
      ? (parsed as ipaddr.IPv6).toNormalizedString()
      : (parsed as ipaddr.IPv4).toString();

  const routable = isPublicRoutableIp(trimmed);
  return {
    normalizedIp,
    version,
    isPublic: routable.allowed,
    restrictionReason: routable.reason,
  };
}

export function validateAndNormalizeUrl(raw: string): {
  normalizedUrl: string;
  hostname: string;
  protocol: "http:" | "https:";
} {
  let parsed: URL;
  try {
    parsed = new URL(raw.trim());
  } catch {
    throw new TargetValidationError("Invalid URL syntax (include http:// or https://).", "INVALID_URL");
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new TargetValidationError("Only http:// and https:// URLs are supported.", "UNSUPPORTED_URL_SCHEME");
  }
  if (parsed.username || parsed.password) {
    throw new TargetValidationError("URLs with embedded credentials are prohibited.", "CREDENTIALS_IN_URL");
  }
  return {
    normalizedUrl: parsed.toString(),
    hostname: parsed.hostname.replace(/^\[|\]$/g, "").toLowerCase(),
    protocol: parsed.protocol,
  };
}

export function validateAndNormalizeHash(raw: string): {
  normalizedHash: string;
  algorithm: "md5" | "sha1" | "sha256" | "sha512";
} {
  const cleaned = raw.trim().toLowerCase();
  if (!/^[a-f0-9]+$/.test(cleaned)) {
    throw new TargetValidationError("File hash must contain only hexadecimal characters (0-9, a-f).", "INVALID_HASH");
  }
  if (cleaned.length === 32) return { normalizedHash: cleaned, algorithm: "md5" };
  if (cleaned.length === 40) return { normalizedHash: cleaned, algorithm: "sha1" };
  if (cleaned.length === 64) return { normalizedHash: cleaned, algorithm: "sha256" };
  if (cleaned.length === 128) return { normalizedHash: cleaned, algorithm: "sha512" };
  throw new TargetValidationError(
    `Unsupported hash length (${cleaned.length} chars). Expected MD5 (32), SHA-1 (40), SHA-256 (64), or SHA-512 (128).`,
    "UNSUPPORTED_HASH_LENGTH"
  );
}

/**
 * Converts a Bangladeshi mobile number written without "+" (01712-345678, 8801712345678) to
 * +880 form. Returns null for anything else: other local numbers do not reveal their country.
 */
function normalizeBangladeshMobile(raw: string): string | null {
  const match = /^(?:0|(?:00)?880)(1[3-9]\d{8})$/.exec(raw.replace(/[\s()-]/g, ""));
  return match ? `+880${match[1]}` : null;
}

export function validateAndNormalizePhone(raw: string, defaultCountry?: string): {
  e164: string;
  international: string;
  national: string;
  countryCode?: string;
  callingCode: string;
  isValid: boolean;
  isPossible: boolean;
  type?: string;
} {
  const cleaned = (!defaultCountry && normalizeBangladeshMobile(raw)) || raw.trim();
  const parsed = parsePhoneNumberFromString(
    cleaned,
    defaultCountry ? (defaultCountry.toUpperCase() as never) : undefined
  );
  if (!parsed || !parsed.isPossible()) {
    throw new TargetValidationError(
      "Invalid phone number format. Start with + and the country code (e.g., +8801712345678). Only Bangladeshi mobile numbers can be entered without it (e.g., 01712345678).",
      "INVALID_PHONE"
    );
  }
  return {
    e164: parsed.number,
    international: parsed.formatInternational(),
    national: parsed.formatNational(),
    countryCode: parsed.country,
    callingCode: `+${parsed.countryCallingCode}`,
    isValid: parsed.isValid(),
    isPossible: parsed.isPossible(),
    type: parsed.getType(),
  };
}

export function validateAndNormalizeUsername(raw: string): string {
  const cleaned = raw.trim().replace(/^@/, "");
  if (!/^[a-zA-Z0-9._-]{2,64}$/.test(cleaned)) {
    throw new TargetValidationError(
      "Username must be 2–64 characters containing letters, numbers, dots, underscores, or hyphens.",
      "INVALID_USERNAME"
    );
  }
  return cleaned;
}

export function validateAndNormalizeOrganization(raw: string): string {
  const cleaned = raw.trim().replace(/\s+/g, " ");
  if (cleaned.length < 2 || cleaned.length > 160) {
    throw new TargetValidationError(
      "Organization name must be between 2 and 160 characters.",
      "INVALID_ORGANIZATION"
    );
  }
  return cleaned;
}

export function detectTargetType(rawInput: string): TargetType {
  const val = rawInput.trim();
  if (/^https?:\/\//i.test(val)) return "url";
  if (/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(val)) return "email";
  if (ipaddr.isValid(val.replace(/^\[|\]$/g, ""))) return "ip";
  if (/^[a-f0-9]{32}$|^[a-f0-9]{40}$|^[a-f0-9]{64}$|^[a-f0-9]{128}$/i.test(val)) return "hash";
  if (/^\+[1-9][\d\s()-]{6,20}$/.test(val) || normalizeBangladeshMobile(val)) return "phone";
  const domainCandidate = val.endsWith(".") ? val.slice(0, -1) : val;
  if (
    domainCandidate.includes(".") &&
    !domainCandidate.includes(" ") &&
    !domainCandidate.includes("/") &&
    !domainCandidate.includes(":")
  ) {
    const ascii = domainToASCII(domainCandidate.toLowerCase());
    if (
      ascii &&
      /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,}|xn--[a-z0-9-]+)$/i.test(ascii)
    ) {
      return "domain";
    }
  }
  if (val.includes(" ") || /,|\b(inc|llc|ltd|corp|gmbh|plc|ag|foundation)\b/i.test(val)) {
    return "organization";
  }
  return "username";
}

export function canonicalizeTarget(
  targetType: TargetType,
  rawInput: string
): { canonical: string; metadata: Record<string, unknown> } {
  switch (targetType) {
    case "domain": {
      const d = validateAndNormalizeDomain(rawInput);
      return { canonical: d.asciiDomain, metadata: d };
    }
    case "email": {
      const e = validateAndNormalizeEmail(rawInput);
      return { canonical: e.normalizedEmail, metadata: e };
    }
    case "ip": {
      const ip = validateAndNormalizeIp(rawInput);
      if (!ip.isPublic) {
        throw new TargetValidationError(
          `Private/reserved IP '${ip.normalizedIp}' is blocked from external OSINT lookup (${ip.restrictionReason}).`,
          "NON_PUBLIC_IP"
        );
      }
      return { canonical: ip.normalizedIp, metadata: ip };
    }
    case "url": {
      const u = validateAndNormalizeUrl(rawInput);
      return { canonical: u.normalizedUrl, metadata: u };
    }
    case "hash": {
      const h = validateAndNormalizeHash(rawInput);
      return { canonical: h.normalizedHash, metadata: h };
    }
    case "phone": {
      const p = validateAndNormalizePhone(rawInput);
      return { canonical: p.e164, metadata: p };
    }
    case "username": {
      const u = validateAndNormalizeUsername(rawInput);
      return { canonical: u, metadata: { handle: u } };
    }
    case "organization": {
      const o = validateAndNormalizeOrganization(rawInput);
      return { canonical: o, metadata: { legalQuery: o } };
    }
    case "file": {
      return { canonical: rawInput.trim(), metadata: {} };
    }
  }
}
