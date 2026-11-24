import React from "react";
import { InvestigationWorkbench } from "@/components/osint/InvestigationWorkbench";

export default function SocialIntelligencePage() {
  return (
    <div className="space-y-5">
      <div className="rounded-xl border border-amber-300 bg-amber-50/90 dark:border-amber-500/30 dark:bg-amber-500/10 p-4 text-sm text-foreground/90 leading-relaxed shadow-sm">
        <strong className="text-amber-900 dark:text-amber-300">
          Epistemic & Platform Policy Notice:
        </strong>{" "}
        Queries only official permitted public REST APIs (GitHub, GitLab, Keybase, HackerNews) and
        optional Brave Search API. Login barriers, CAPTCHAs, and follower lists are never scraped.
        Matching username strings across platforms are classified as unverified handle coincidences
        until corroborated.
      </div>

      <InvestigationWorkbench
        heading="Social & Public Handle Intelligence"
        description="Checks handle presence, public bio/link declarations, and account creation timestamps across permitted public developer and identity APIs."
        lockedTargetType="username"
        placeholder="torvalds"
      />
    </div>
  );
}
