import React from "react";
import { InvestigationWorkbench } from "@/components/osint/InvestigationWorkbench";

export default function DomainIntelligencePage() {
  return (
    <InvestigationWorkbench
      heading="Domain & Authoritative DNS Intelligence"
      description="IDN normalization, Cloudflare DNS-over-HTTPS (A, AAAA, MX, NS, TXT, CNAME, SOA, CAA, SPF, DMARC, DNSSEC), RFC 9083 RDAP registration, X.509 TLS inspection, crt.sh Certificate Transparency & passive subdomain discovery, and passive HTTP security posture."
      lockedTargetType="domain"
      placeholder="cloudflare.com"
    />
  );
}
