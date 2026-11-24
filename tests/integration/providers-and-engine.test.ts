import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { PDFDocument } from "pdf-lib";
import { resetTestDatabase, withUserRls } from "@/lib/db";
import { registerUserAccount } from "@/lib/auth/session";
import { executeUniversalInvestigation } from "@/lib/engine/orchestrator";
import { exportReportArtifact } from "@/lib/reports/generator";
import { cloudflareDohProvider } from "@/lib/providers/adapters/cloudflare-doh";
import { rdapRegistryProvider } from "@/lib/providers/adapters/rdap-registry";
import { ripeStatAsnProvider } from "@/lib/providers/adapters/ripestat-asn";
import { safeHttpProvider } from "@/lib/providers/adapters/safe-http";
import { tlsInspectorProvider } from "@/lib/providers/adapters/tls-inspector";
import { createPublicProfilesProvider } from "@/lib/providers/adapters/public-profiles";
import {
  createVirusTotalProvider,
  createAbuseIpDbProvider,
  createGoogleSafeBrowsingProvider,
  createHibpProvider,
  createIpInfoProvider,
  createShodanProvider,
  createCensysProvider,
  createBraveSearchProvider,
  createThreatFoxProvider,
} from "@/lib/providers/adapters/authenticated-threat-intel";
import { localIdentityProvider } from "@/lib/providers/adapters/local-identity";
import type { InvestigationContext, OsintProvider } from "@/lib/providers/types";

const BASE_CTX: InvestigationContext = {
  investigationId: "00000000-0000-0000-0000-000000000010",
  workspaceId: "00000000-0000-0000-0000-000000000020",
  userId: "00000000-0000-0000-0000-000000000030",
  targetType: "domain",
  rawInput: "example.com",
  canonicalTarget: "example.com",
  scopePurpose: "Integration test",
  externalConsentGranted: true,
};

describe("Live Zero-Key Public OSINT Providers (DNS, RDAP, BGP ASN, Safe HTTP, TLS)", () => {
  it("resolves live DNS records (A/AAAA/NS/TXT/SOA/SPF/DMARC) for example.com via Cloudflare DoH", async () => {
    const res = await cloudflareDohProvider.execute("example.com", {
      ...BASE_CTX,
      targetType: "domain",
      canonicalTarget: "example.com",
    });
    expect(res.status).toBe("completed");
    expect(res.findings.some((f) => f.featureCode === "DOM-02")).toBe(true);
    expect(res.findings.some((f) => f.featureCode === "DOM-03")).toBe(true);
    expect(res.sources.length).toBeGreaterThan(0);
  });

  it("retrieves live RDAP registration & IP allocation for example.com and 1.1.1.1", async () => {
    const domRdap = await rdapRegistryProvider.execute("example.com", {
      ...BASE_CTX,
      targetType: "domain",
      canonicalTarget: "example.com",
    });
    expect(["completed", "partial"]).toContain(domRdap.status);
    expect(domRdap.findings.some((f) => f.featureCode === "DOM-04")).toBe(true);

    const ipRdap = await rdapRegistryProvider.execute("1.1.1.1", {
      ...BASE_CTX,
      targetType: "ip",
      rawInput: "1.1.1.1",
      canonicalTarget: "1.1.1.1",
    });
    expect(["completed", "partial"]).toContain(ipRdap.status);
    expect(ipRdap.findings.some((f) => f.featureCode === "NET-02")).toBe(true);
  });

  it("retrieves live RIPEstat BGP ASN & coarse network geolocation estimate with mandatory disclaimer for 1.1.1.1", async () => {
    const asnRes = await ripeStatAsnProvider.execute("1.1.1.1", {
      ...BASE_CTX,
      targetType: "ip",
      rawInput: "1.1.1.1",
      canonicalTarget: "1.1.1.1",
    });
    expect(asnRes.status).toBe("completed");
    const asnFinding = asnRes.findings.find((f) => f.featureCode === "NET-03");
    expect(asnFinding).toBeDefined();
    expect(JSON.stringify(asnFinding?.attributes)).toContain("13335");

    const geoFinding = asnRes.findings.find((f) => f.featureCode === "NET-06");
    if (geoFinding) {
      expect(geoFinding.summary.toLowerCase()).toMatch(/coarse|not.*precise|network/i);
    }
  });

  it("inspects live HTTPS response metadata, security headers, and X.509 TLS certificate for https://example.com", async () => {
    const [httpRes, tlsRes] = await Promise.all([
      safeHttpProvider.execute("https://example.com", {
        ...BASE_CTX,
        targetType: "url",
        rawInput: "https://example.com",
        canonicalTarget: "https://example.com/",
      }),
      tlsInspectorProvider.execute("https://example.com", {
        ...BASE_CTX,
        targetType: "url",
        rawInput: "https://example.com",
        canonicalTarget: "https://example.com/",
      }),
    ]);

    expect(httpRes.status).toBe("completed");
    expect(httpRes.findings.some((f) => f.featureCode === "WEB-03")).toBe(true);
    expect(httpRes.findings.some((f) => f.featureCode === "WEB-04")).toBe(true);

    expect(tlsRes.status).toBe("completed");
    expect(tlsRes.findings.some((f) => f.featureCode === "WEB-05")).toBe(true);
  });
});

describe("Authenticated Threat Intel & Public Profile Adapter Contracts (Honest Status, Rate Limits & Unknown Hashes)", () => {
  const savedEnv = { ...process.env };

  afterEach(() => {
    process.env = { ...savedEnv };
  });

  it("distinguishes confirmed public profiles, 404 unregistered handles, and 429 rate limits without asserting identity", async () => {
    const mockedProfiles = createPublicProfilesProvider(async (url) => {
      const u = String(url);
      if (u.includes("api.github.com")) {
        return new Response(
          JSON.stringify({
            login: "sec-researcher",
            name: "Security Researcher",
            html_url: "https://github.com/sec-researcher",
            bio: "Defensive OSINT",
            blog: "https://example.org",
            created_at: "2020-01-01T00:00:00Z",
          }),
          { status: 200 }
        );
      }
      if (u.includes("gitlab.com")) {
        return new Response(JSON.stringify([]), { status: 200 }); // Not found
      }
      if (u.includes("keybase.io")) {
        return new Response("Too Many Requests", { status: 429 }); // Rate limited!
      }
      return new Response("null", { status: 200 }); // HackerNews not found
    });

    const res = await mockedProfiles.execute("sec-researcher", {
      ...BASE_CTX,
      targetType: "username",
      rawInput: "sec-researcher",
      canonicalTarget: "sec-researcher",
    });

    expect(res.status).toBe("partial"); // Because Keybase returned 429
    const matrix = res.findings.find((f) => f.featureCode === "SOC-01")!;
    const attrs = matrix.attributes as {
      foundPlatforms: Array<{ platform: string }>;
      availableOrUnregisteredPlatforms: string[];
      inconclusivePlatforms: Array<{ platform: string; state: string }>;
    };
    expect(attrs.foundPlatforms.map((p) => p.platform)).toEqual(["GitHub"]);
    expect(attrs.availableOrUnregisteredPlatforms).toContain("GitLab");
    expect(attrs.availableOrUnregisteredPlatforms).toContain("HackerNews");
    expect(attrs.inconclusivePlatforms).toEqual([
      expect.objectContaining({ platform: "Keybase", state: "rate_limited" }),
    ]);

    const ghProfile = res.findings.find((f) => f.featureCode === "SOC-02")!;
    expect(ghProfile.confidence).toBe("low");
    expect(String(ghProfile.attributes.identityDisclaimer)).toMatch(/unverified/i);
  });

  it("reports not_configured when API keys are absent, handles HTTP 429 rate limits, and NEVER classifies unseen VirusTotal hashes (HTTP 404) as safe", async () => {
    delete process.env.VIRUSTOTAL_API_KEY;
    delete process.env.ABUSEIPDB_API_KEY;
    delete process.env.GOOGLE_SAFE_BROWSING_API_KEY;
    delete process.env.HIBP_API_KEY;
    delete process.env.IPINFO_TOKEN;
    delete process.env.SHODAN_API_KEY;
    delete process.env.CENSYS_PAT;
    delete process.env.BRAVE_SEARCH_API_KEY;
    delete process.env.THREATFOX_AUTH_KEY;

    const allKeyed = [
      createVirusTotalProvider(),
      createAbuseIpDbProvider(),
      createGoogleSafeBrowsingProvider(),
      createHibpProvider(),
      createIpInfoProvider(),
      createShodanProvider(),
      createCensysProvider(),
      createBraveSearchProvider(),
      createThreatFoxProvider(),
    ];

    for (const p of allKeyed) {
      expect(p.isConfigured()).toBe(false);
      const r = await p.execute("1.1.1.1", {
        ...BASE_CTX,
        targetType: p.supportedTypes[0],
        canonicalTarget: "1.1.1.1",
      });
      expect(r.status).toBe("not_configured");
    }

    // Configure VirusTotal key and test 404 unseen hash vs 429 rate limit
    process.env.VIRUSTOTAL_API_KEY = "test-vt-key";
    const unseenHash = "a".repeat(64);

    const vt404 = createVirusTotalProvider(async () => new Response("Not Found", { status: 404 }));
    const res404 = await vt404.execute(unseenHash, {
      ...BASE_CTX,
      targetType: "hash",
      rawInput: unseenHash,
      canonicalTarget: unseenHash,
    });
    expect(res404.status).toBe("completed");
    expect(res404.confidence).toBe("unverified");
    expect(res404.findings[0].confidence).toBe("unverified");
    expect(res404.findings[0].summary.toLowerCase()).toMatch(/no prior observation|unverified/);
    expect(String(res404.findings[0].attributes.verdict)).not.toContain("safe");
    expect(String(res404.findings[0].attributes.verdict)).not.toContain("clean");

    const vt429 = createVirusTotalProvider(
      async () =>
        new Response("Quota exceeded", {
          status: 429,
          headers: { "x-ratelimit-remaining": "0" },
        })
    );
    const res429 = await vt429.execute(unseenHash, {
      ...BASE_CTX,
      targetType: "hash",
      rawInput: unseenHash,
      canonicalTarget: unseenHash,
    });
    expect(res429.status).toBe("rate_limited");
  });
});

describe("Universal Investigation Engine, Partial Failures, IOC Matching & Multi-Format Exports", () => {
  beforeEach(async () => {
    await resetTestDatabase();
  });

  it("persists findings & provenance, preserves partial results when one provider fails, matches workspace IOCs, exports formula-safe CSV/JSON/STIX/PDF, and allows owner deletion", async () => {
    const { user } = await registerUserAccount({
      email: "lead@sentinel.local",
      fullName: "Lead Threat Hunter",
      password: "HunterPassword123",
      acceptEthicalUse: true,
    });

    // Seed a workspace malicious IOC entry to verify THR-05 matching
    await withUserRls(user.id, (tx) =>
      tx.query(
        `INSERT INTO public.ioc_entries
          (workspace_id, created_by, indicator_type, indicator_value, classification, tags, source_label, notes)
         VALUES ($1, $2, 'domain', 'c2-test.example.com', 'malicious', ARRAY['phishing', 'c2'], 'Internal SOC Feed', 'Verified C2 infrastructure')`,
        [user.defaultWorkspaceId, user.id]
      )
    );

    // Custom provider injecting a formula-injection attempt + a failing provider to test partial execution resilience
    const formulaEdgeProvider: OsintProvider<string> = {
      id: "formula-edge-test",
      name: "Formula Injection Regression Adapter",
      category: "Test",
      supportedTypes: ["domain"],
      requiresApiKey: false,
      apiKeyEnvVars: [],
      freeTierAvailable: true,
      commercialNote: "Test",
      dataSentDisclosure: "None",
      isExternalSubmission: false,
      isConfigured: () => true,
      validateInput: (i) => String(i),
      async execute() {
        const now = new Date().toISOString();
        return {
          providerId: "formula-edge-test",
          providerName: "Formula Injection Regression Adapter",
          status: "completed",
          findings: [
            {
              providerId: "formula-edge-test",
              module: "domain",
              featureCode: "DOM-13",
              category: "Banner Metadata",
              title: "=CMD|' /C calc'!A0",
              summary: "@SUM(1+1) untrusted banner payload",
              severity: "low",
              confidence: "medium",
              sensitivity: "public",
              attributes: { verdict: "no_detections" },
              sourceKey: "src-formula",
              observedAt: now,
              queriedAt: now,
              dedupKey: "formula-test-1",
            },
          ],
          entities: [],
          relationships: [],
          sources: [
            {
              key: "src-formula",
              providerId: "formula-edge-test",
              sourceName: "Test Source",
              sourceUrl: "https://example.com/evidence",
              sourceType: "http_inspection",
              queriedAt: now,
              observedAt: now,
              citationLabel: "Example Evidence Citation",
            },
          ],
          observedAt: now,
          queriedAt: now,
          durationMs: 5,
          errors: [],
          confidence: "medium",
          sensitivity: "public",
        };
      },
    };

    const failingProvider: OsintProvider<string> = {
      id: "simulated-timeout-provider",
      name: "Simulated Upstream Timeout Adapter",
      category: "Test",
      supportedTypes: ["domain"],
      requiresApiKey: false,
      apiKeyEnvVars: [],
      freeTierAvailable: true,
      commercialNote: "Test",
      dataSentDisclosure: "None",
      isExternalSubmission: true,
      isConfigured: () => true,
      validateInput: (i) => String(i),
      async execute() {
        const now = new Date().toISOString();
        return {
          providerId: "simulated-timeout-provider",
          providerName: "Simulated Upstream Timeout Adapter",
          status: "failed",
          findings: [],
          entities: [],
          relationships: [],
          sources: [],
          observedAt: now,
          queriedAt: now,
          durationMs: 120,
          errors: [{ code: "UPSTREAM_TIMEOUT", message: "Upstream provider timed out" }],
          confidence: "unverified",
          sensitivity: "public",
        };
      },
    };

    const details = await executeUniversalInvestigation({
      userId: user.id,
      workspaceId: user.defaultWorkspaceId,
      providerOverrides: [localIdentityProvider, formulaEdgeProvider, failingProvider],
      input: {
        targetType: "domain",
        targetValue: "c2-test.example.com",
        scopePurpose: "SOC incident verification",
        authorizationConfirmed: true,
        externalDisclosureAccepted: true,
      },
    });

    expect(details).not.toBeNull();
    // Partial failure preserved valid findings!
    expect(details!.investigation.status).toBe("partial");
    const codes = details!.findings.map((f) => (f as { feature_code: string }).feature_code);
    expect(codes).toContain("DOM-01");
    expect(codes).toContain("THR-05"); // Matched workspace IOC!
    expect(codes).toContain("THR-09"); // Multi-provider verdict comparison!
    expect(codes).toContain("THR-10"); // Defensive summary!

    const invId = String(details!.investigation.id);

    // Export JSON, CSV, STIX 2.1, and PDF
    const jsonExp = await exportReportArtifact({
      userId: user.id,
      userEmail: user.email,
      workspaceId: user.defaultWorkspaceId,
      format: "json",
      investigationId: invId,
    });
    const parsedJson = JSON.parse(jsonExp.body.toString("utf8"));
    expect(parsedJson.evidenceReferences.length).toBeGreaterThanOrEqual(2);
    expect(parsedJson.confidenceAndLimitations.failedOrRateLimitedProviders.length).toBe(1);

    const csvExp = await exportReportArtifact({
      userId: user.id,
      userEmail: user.email,
      workspaceId: user.defaultWorkspaceId,
      format: "csv",
      investigationId: invId,
    });
    const csvStr = csvExp.body.toString("utf8");
    expect(csvStr).toContain(`"'=CMD|' /C calc'!A0"`);
    expect(csvStr).toContain(`"'@SUM(1+1)`);

    const stixExp = await exportReportArtifact({
      userId: user.id,
      userEmail: user.email,
      workspaceId: user.defaultWorkspaceId,
      format: "stix",
      investigationId: invId,
    });
    const stixBundle = JSON.parse(stixExp.body.toString("utf8"));
    expect(stixBundle.type).toBe("bundle");
    expect(stixBundle.objects.some((o: { type: string }) => o.type === "indicator")).toBe(true);

    const pdfExp = await exportReportArtifact({
      userId: user.id,
      userEmail: user.email,
      workspaceId: user.defaultWorkspaceId,
      format: "pdf",
      investigationId: invId,
    });
    expect(pdfExp.body.subarray(0, 5).toString("ascii")).toBe("%PDF-");
    const loadedPdf = await PDFDocument.load(pdfExp.body);
    expect(loadedPdf.getPageCount()).toBeGreaterThanOrEqual(1);

    // Owner can delete their own investigation cleanly
    await withUserRls(user.id, (tx) =>
      tx.query("DELETE FROM public.investigations WHERE id = $1", [invId])
    );
    const afterDel = await withUserRls(user.id, (tx) =>
      tx.query("SELECT id FROM public.investigations WHERE id = $1", [invId])
    );
    expect(afterDel.rows.length).toBe(0);
  });
});
