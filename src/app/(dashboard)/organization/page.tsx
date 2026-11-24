import React from "react";
import { InvestigationWorkbench } from "@/components/osint/InvestigationWorkbench";

export default function OrganizationIntelligencePage() {
  return (
    <div className="space-y-5">
      <div className="rounded-xl border border-amber-300 bg-amber-50/90 dark:border-amber-500/30 dark:bg-amber-500/10 p-4 text-sm text-foreground/90 leading-relaxed shadow-sm">
        <strong className="text-amber-900 dark:text-amber-300">Corporate Scope Boundary:</strong>{" "}
        Queries public GLEIF Legal Entity Identifier (LEI) registries, documented subsidiary
        filings, official public organization accounts, and authorized web search. Unnecessary
        personal employee profiling is not performed. Tip: To inspect an organization&apos;s primary
        domain infrastructure and{" "}
        <code className="rounded bg-amber-100 px-1.5 py-0.5 font-mono text-xs font-semibold text-amber-950 dark:bg-amber-500/20 dark:text-amber-200">
          /.well-known/security.txt
        </code>{" "}
        disclosure policy (ORG-02 / ORG-05 / ORG-07), also run its apex domain in Domain
        Intelligence.
      </div>

      <InvestigationWorkbench
        heading="Organization & Corporate Registry Intelligence"
        description="GLEIF open Legal Entity Identifier (LEI) lookup, direct subsidiary relationships, official GitHub organization presence, and optional Brave Search discovery."
        lockedTargetType="organization"
        placeholder="Cloudflare"
      />
    </div>
  );
}
