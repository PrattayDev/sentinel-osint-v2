import React from "react";
import { InvestigationWorkbench } from "@/components/osint/InvestigationWorkbench";

export default function WebIntelligencePage() {
  return (
    <InvestigationWorkbench
      heading="Website & URL Intelligence (SSRF-Hardened)"
      description="Inspects hop-by-hop redirect chains (IP-pinned against DNS rebinding, localhost, RFC1918, and cloud IMDS), HTTP response & security headers, X.509 TLS certificates, static page metadata, Internet Archive Wayback/CDX captures, VirusTotal v3, and Google Safe Browsing v4."
      lockedTargetType="url"
      placeholder="https://www.cloudflare.com"
    />
  );
}
