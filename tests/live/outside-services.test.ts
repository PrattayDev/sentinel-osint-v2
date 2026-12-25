// These tests call real outside services, so they can fail when a service is slow or down.
// They run with `npm run test:live` and weekly on GitHub, never as part of `npm test`.
import { describe, expect, it } from "vitest";
import { cloudflareDohProvider } from "@/lib/providers/adapters/cloudflare-doh";
import { rdapRegistryProvider } from "@/lib/providers/adapters/rdap-registry";
import { ripeStatAsnProvider } from "@/lib/providers/adapters/ripestat-asn";
import { safeHttpProvider } from "@/lib/providers/adapters/safe-http";
import { tlsInspectorProvider } from "@/lib/providers/adapters/tls-inspector";
import type { InvestigationContext } from "@/lib/providers/types";
import { safeHttpInspect } from "@/lib/security/ssrf-guard";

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

describe("SSRF-guarded HTTP client against a live site", () => {
  it("enforces streaming byte limits and socket timeouts on live public HTTP inspection", async () => {
    await expect(
      safeHttpInspect("https://example.com", {
        maxBytes: 64,
        timeoutMs: 8_000,
      })
    ).rejects.toThrow(/exceed|RESPONSE_TOO_LARGE/i);

    await expect(
      safeHttpInspect("https://example.com", {
        timeoutMs: 1,
      })
    ).rejects.toThrow(/timed out|TIMEOUT/i);
  });
});
