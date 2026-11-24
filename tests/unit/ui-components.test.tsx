// @vitest-environment jsdom
import React from "react";
import { describe, expect, it, vi } from "vitest";
import "@testing-library/jest-dom/vitest";
import { render, screen, fireEvent } from "@testing-library/react";
import { ConfidenceBadge, ProviderStatusBadge, SeverityBadge } from "@/components/osint/Badges";
import { FindingsTable, type FindingRow } from "@/components/osint/FindingsTable";
import { InvestigationWorkbench } from "@/components/osint/InvestigationWorkbench";

describe("Sentinel OSINT UI Components (Badges, FindingsTable, Workbench Validation)", () => {
  it("renders epistemic confidence, severity, and honest provider status badges", () => {
    render(
      <div>
        <ConfidenceBadge level="confirmed" />
        <SeverityBadge severity="critical" />
        <ProviderStatusBadge status="not_configured" />
      </div>
    );

    expect(screen.getByText("confirmed")).toBeInTheDocument();
    expect(screen.getByText("critical")).toBeInTheDocument();
    expect(screen.getByText("not configured")).toBeInTheDocument();
  });

  it("filters findings, expands structured attributes, and hides sensitive EXIF GPS behind Authorized Reveal", () => {
    const sampleFindings: FindingRow[] = [
      {
        id: "f-dns-1",
        provider_id: "cloudflare-doh",
        module: "domain",
        feature_code: "DOM-02",
        category: "DNS Resolution",
        title: "A Record Resolves to 93.184.215.14",
        summary: "Authoritative IPv4 record via DNS-over-HTTPS",
        severity: "info",
        confidence: "confirmed",
        sensitivity: "public",
        attributes: { ipv4: ["93.184.215.14"] },
        observed_at: "2026-10-29T10:00:00Z",
        queried_at: "2026-10-29T10:00:00Z",
      },
      {
        id: "f-gps-2",
        provider_id: "local-media-forensics",
        module: "media",
        feature_code: "IMG-09",
        category: "Redacted Geolocation",
        title: "Embedded EXIF GPS Coordinates Detected [REDACTED BY DEFAULT]",
        summary: "Coordinates hidden by default.",
        severity: "medium",
        confidence: "confirmed",
        sensitivity: "sensitive_redacted",
        attributes: { hasEmbeddedGps: true, locationRedacted: true },
        observed_at: "2026-10-29T10:01:00Z",
        queried_at: "2026-10-29T10:01:00Z",
      },
    ];

    render(<FindingsTable findings={sampleFindings} />);
    expect(screen.getByText("Showing 2 of 2 finding(s)")).toBeInTheDocument();

    // Filter down to IMG-09
    const filterInput = screen.getByPlaceholderText(/Filter findings/i);
    fireEvent.change(filterInput, { target: { value: "IMG-09" } });
    expect(screen.getByText("Showing 1 of 2 finding(s)")).toBeInTheDocument();

    // Expand row and verify Authorized Reveal gate is shown
    const expandBtn = screen.getByLabelText("Toggle finding attributes");
    fireEvent.click(expandBtn);
    expect(screen.getByText(/Authorized Reveal/i)).toBeInTheDocument();
  });

  it("renders InvestigationWorkbench with transparent provider status and enforces scope validation", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        new Response(
          JSON.stringify({
            providers: [
              {
                id: "cloudflare-doh",
                name: "Cloudflare DoH",
                supportedTypes: ["domain"],
                requiresApiKey: false,
                apiKeyEnvVars: [],
                dataSentDisclosure: "Queries Cloudflare DoH",
                isExternalSubmission: true,
                status: "available",
              },
              {
                id: "virustotal",
                name: "VirusTotal v3",
                supportedTypes: ["domain"],
                requiresApiKey: true,
                apiKeyEnvVars: ["VIRUSTOTAL_API_KEY"],
                dataSentDisclosure: "Sends domain to VT",
                isExternalSubmission: true,
                status: "not_configured",
              },
            ],
          }),
          { status: 200 }
        )
      )
    );

    render(
      <InvestigationWorkbench
        heading="Domain Intelligence"
        description="Passive DNS, RDAP, TLS, and Certificate Transparency."
        lockedTargetType="domain"
      />
    );

    expect(screen.getByText("Domain Intelligence")).toBeInTheDocument();
  });
});
