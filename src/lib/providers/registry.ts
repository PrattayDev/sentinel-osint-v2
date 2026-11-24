import type { OsintProvider, TargetType } from "@/lib/providers/types";
import { localIdentityProvider } from "@/lib/providers/adapters/local-identity";
import { cloudflareDohProvider } from "@/lib/providers/adapters/cloudflare-doh";
import { rdapRegistryProvider } from "@/lib/providers/adapters/rdap-registry";
import { ripeStatAsnProvider } from "@/lib/providers/adapters/ripestat-asn";
import { tlsInspectorProvider } from "@/lib/providers/adapters/tls-inspector";
import { safeHttpProvider } from "@/lib/providers/adapters/safe-http";
import { crtShProvider } from "@/lib/providers/adapters/crtsh-ct";
import { waybackArchiveProvider } from "@/lib/providers/adapters/wayback-archive";
import { publicProfilesProvider } from "@/lib/providers/adapters/public-profiles";
import { gleifLeiProvider } from "@/lib/providers/adapters/gleif-lei";
import {
  virusTotalProvider,
  abuseIpDbProvider,
  googleSafeBrowsingProvider,
  hibpProvider,
  ipInfoProvider,
  shodanProvider,
  censysProvider,
  braveSearchProvider,
  threatFoxProvider,
} from "@/lib/providers/adapters/authenticated-threat-intel";

export const ALL_OSINT_PROVIDERS: OsintProvider<string>[] = [
  localIdentityProvider,
  cloudflareDohProvider,
  rdapRegistryProvider,
  ripeStatAsnProvider,
  tlsInspectorProvider,
  safeHttpProvider,
  crtShProvider,
  waybackArchiveProvider,
  publicProfilesProvider,
  gleifLeiProvider,
  virusTotalProvider,
  abuseIpDbProvider,
  googleSafeBrowsingProvider,
  hibpProvider,
  ipInfoProvider,
  shodanProvider,
  censysProvider,
  braveSearchProvider,
  threatFoxProvider,
];

export function getProvidersForTargetType(targetType: TargetType): OsintProvider<string>[] {
  return ALL_OSINT_PROVIDERS.filter((p) => p.supportedTypes.includes(targetType));
}

export function getProviderCatalogSummary() {
  return ALL_OSINT_PROVIDERS.map((p) => ({
    id: p.id,
    name: p.name,
    category: p.category,
    supportedTypes: p.supportedTypes,
    requiresApiKey: p.requiresApiKey,
    apiKeyEnvVars: p.apiKeyEnvVars,
    freeTierAvailable: p.freeTierAvailable,
    commercialNote: p.commercialNote,
    dataSentDisclosure: p.dataSentDisclosure,
    isExternalSubmission: p.isExternalSubmission,
    status: p.isConfigured() ? ("available" as const) : ("not_configured" as const),
  }));
}
