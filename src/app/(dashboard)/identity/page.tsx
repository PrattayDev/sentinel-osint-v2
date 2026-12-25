"use client";

import React, { useState } from "react";
import { InvestigationWorkbench } from "@/components/osint/InvestigationWorkbench";

export default function IdentityIntelligencePage() {
  const [subMode, setSubMode] = useState<"email" | "phone">("email");

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center gap-2.5">
        <button
          type="button"
          onClick={() => setSubMode("email")}
          className={`rounded-lg px-4 py-2 text-sm font-bold transition-all ${
            subMode === "email"
              ? "bg-amber-100 text-amber-950 border border-amber-400 shadow-sm dark:bg-amber-500/20 dark:text-amber-200 dark:border-amber-500/40"
              : "border border-border bg-card text-muted-foreground hover:text-foreground"
          }`}
        >
          Email & Mail Auth Posture (ID-01..ID-04, ID-10)
        </button>
        <button
          type="button"
          onClick={() => setSubMode("phone")}
          className={`rounded-lg px-4 py-2 text-sm font-bold transition-all ${
            subMode === "phone"
              ? "bg-amber-100 text-amber-950 border border-amber-400 shadow-sm dark:bg-amber-500/20 dark:text-amber-200 dark:border-amber-500/40"
              : "border border-border bg-card text-muted-foreground hover:text-foreground"
          }`}
        >
          Phone ITU Numbering Metadata (ID-07, ID-08)
        </button>
      </div>

      <div className="rounded-xl border border-amber-300 bg-amber-50/90 dark:border-amber-500/30 dark:bg-amber-500/10 p-4 text-sm text-foreground/90 leading-relaxed shadow-sm">
        <strong className="text-amber-900 dark:text-amber-300">Identity Privacy Safeguards:</strong>{" "}
        Sentinel never performs carrier subscriber lookups, login/recovery enumeration, or plaintext
        password retrieval. Handle/email correlation remains strictly evidence-based.
      </div>

      {subMode === "email" ? (
        <InvestigationWorkbench
          key="email-wb"
          heading="Identity Intelligence — Email & Anti-Spoofing Analysis"
          description="RFC 5322 & IDN validation, disposable provider detection, live MX/SPF/DMARC/MTA-STS spoofing posture, and authorized Have I Been Pwned v3 exposure metadata."
          lockedTargetType="email"
          placeholder="security@cloudflare.com"
        />
      ) : (
        <InvestigationWorkbench
          key="phone-wb"
          heading="Identity Intelligence — Phone Format & ITU Numbering Plan"
          description="Local libphonenumber ITU-T E.164 format verification, country calling prefix, and numbering plan range classification (zero external carrier/HLR queries). Start with + and the country code. Bangladeshi mobile numbers also work without it, so 017… is read as +880 17…"
          lockedTargetType="phone"
          placeholder="+8801712345678 or 01712345678"
        />
      )}
    </div>
  );
}
