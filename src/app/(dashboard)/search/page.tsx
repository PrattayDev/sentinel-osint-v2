"use client";

import React, { Suspense } from "react";
import { useSearchParams } from "next/navigation";
import { InvestigationWorkbench } from "@/components/osint/InvestigationWorkbench";

function SearchContent() {
  const params = useSearchParams();
  const initialQ = params.get("q") ?? "";

  return (
    <InvestigationWorkbench
      heading="Universal OSINT Investigation Engine"
      description="Classify, normalize, and concurrently query public standards (DNS-over-HTTPS, RDAP, TLS, CT logs, RIPEstat, Wayback, GLEIF, Public Profile APIs) and consented threat-intelligence providers with full provenance."
      initialQuery={initialQ}
    />
  );
}

export default function UniversalSearchPage() {
  return (
    <Suspense fallback={<div className="text-xs text-muted-foreground">Loading search engine...</div>}>
      <SearchContent />
    </Suspense>
  );
}
