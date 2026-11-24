"use client";

import React, { useEffect, useState } from "react";
import { Trash2, AlertTriangle } from "lucide-react";
import { InvestigationWorkbench } from "@/components/osint/InvestigationWorkbench";
import { SeverityBadge } from "@/components/osint/Badges";

export default function ThreatIntelligencePage() {
  const [iocs, setIocs] = useState<Array<Record<string, unknown>>>([]);
  const [indicatorType, setIndicatorType] = useState("hash_sha256");
  const [indicatorValue, setIndicatorValue] = useState("");
  const [classification, setClassification] = useState("suspicious");
  const [tagsInput, setTagsInput] = useState("");
  const [notes, setNotes] = useState("");
  const [iocError, setIocError] = useState<string | null>(null);

  async function loadIocs() {
    const res = await fetch("/api/threat/iocs");
    if (res.ok) {
      const d = await res.json();
      setIocs(d.iocs ?? []);
    }
  }

  useEffect(() => {
    loadIocs();
  }, []);

  async function handleAddIoc(e: React.FormEvent) {
    e.preventDefault();
    setIocError(null);
    const tags = tagsInput
      .split(",")
      .map((t) => t.trim())
      .filter(Boolean);
    const res = await fetch("/api/threat/iocs", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        indicatorType,
        indicatorValue,
        classification,
        tags,
        notes,
      }),
    });
    if (res.ok) {
      setIndicatorValue("");
      setTagsInput("");
      setNotes("");
      loadIocs();
    } else {
      const d = await res.json().catch(() => ({}));
      setIocError(d.error || "Failed to save IOC.");
    }
  }

  async function handleDeleteIoc(id: string) {
    setIocError(null);
    const res = await fetch(`/api/threat/iocs?id=${encodeURIComponent(id)}`, { method: "DELETE" });
    if (res.ok) {
      loadIocs();
    } else {
      const d = await res.json().catch(() => ({}));
      setIocError(d.error || "Failed to delete IOC.");
    }
  }

  return (
    <div className="space-y-8">
      <InvestigationWorkbench
        heading="Threat Intelligence & Cryptographic Hash Reputation"
        description="Evaluates MD5/SHA-1/SHA-256 digests against local workspace IOCs, VirusTotal v3, and abuse.ch ThreatFox. Unknown hashes are strictly classified as UNVERIFIED (never assumed safe), and single-engine detections are contextualized."
        lockedTargetType="hash"
        placeholder="275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
      />

      {/* THR-05 & THR-07: Local Indicator Tagging & Known IOC Matching */}
      <div className="rounded-2xl border border-border bg-card p-6 space-y-4 shadow-sm">
        <div>
          <h2 className="text-base font-bold text-foreground">
            Workspace IOC Ledger & Tagging (THR-05 / THR-07)
          </h2>
          <p className="mt-1 text-sm text-muted-foreground">
            Indicators stored here are automatically matched during future Universal Search, Domain,
            IP, URL, and Hash investigations within your isolated workspace.
          </p>
        </div>

        {iocError && (
          <div
            role="alert"
            className="flex items-center gap-2 rounded-xl border border-red-300 bg-red-50 px-3.5 py-2.5 text-xs font-medium text-red-900 dark:border-red-500/40 dark:bg-red-500/10 dark:text-red-200"
          >
            <AlertTriangle className="h-4 w-4 text-red-600 dark:text-red-400 shrink-0" />
            <span>{iocError}</span>
          </div>
        )}

        <form onSubmit={handleAddIoc} className="grid grid-cols-1 md:grid-cols-12 gap-3">
          <select
            value={indicatorType}
            onChange={(e) => setIndicatorType(e.target.value)}
            className="md:col-span-2 rounded-lg border border-input bg-background px-3.5 py-2.5 text-sm font-medium focus:border-amber-500 focus:outline-none"
          >
            <option value="hash_sha256">SHA-256</option>
            <option value="hash_sha1">SHA-1</option>
            <option value="hash_md5">MD5</option>
            <option value="ip">IP</option>
            <option value="domain">Domain</option>
            <option value="url">URL</option>
            <option value="email">Email</option>
          </select>

          <input
            type="text"
            required
            value={indicatorValue}
            onChange={(e) => setIndicatorValue(e.target.value)}
            placeholder="Indicator value (hash, IP, domain, URL)..."
            className="md:col-span-4 rounded-lg border border-input bg-background px-3.5 py-2.5 text-sm font-mono focus:border-amber-500 focus:outline-none"
          />

          <select
            value={classification}
            onChange={(e) => setClassification(e.target.value)}
            className="md:col-span-2 rounded-lg border border-input bg-background px-3.5 py-2.5 text-sm font-medium focus:border-amber-500 focus:outline-none"
          >
            <option value="malicious">Malicious</option>
            <option value="suspicious">Suspicious</option>
            <option value="benign_infra">Benign Infra</option>
            <option value="false_positive">False Positive</option>
          </select>

          <input
            type="text"
            value={tagsInput}
            onChange={(e) => setTagsInput(e.target.value)}
            placeholder="Tags (phishing, c2)"
            className="md:col-span-2 rounded-lg border border-input bg-background px-3.5 py-2.5 text-sm focus:border-amber-500 focus:outline-none"
          />

          <button
            type="submit"
            className="md:col-span-2 rounded-lg bg-gradient-to-r from-amber-400 via-amber-500 to-yellow-500 border border-amber-600/30 px-4 py-2.5 text-sm font-bold text-stone-950 shadow-sm hover:from-amber-500 hover:to-amber-400"
          >
            Save & Tag IOC
          </button>
        </form>

        {iocs.length > 0 && (
          <div className="divide-y divide-border text-sm">
            {iocs.map((ioc) => (
              <div key={String(ioc.id)} className="py-3 flex items-center justify-between gap-3">
                <div className="min-w-0 flex flex-wrap items-center gap-2.5">
                  <SeverityBadge
                    severity={
                      ioc.classification === "malicious"
                        ? "critical"
                        : ioc.classification === "suspicious"
                          ? "high"
                          : "info"
                    }
                  />
                  <span className="font-mono text-xs font-bold uppercase text-amber-800 dark:text-amber-300">
                    {String(ioc.indicator_type)}
                  </span>
                  <span className="font-mono font-semibold truncate">
                    {String(ioc.indicator_value)}
                  </span>
                  {Array.isArray(ioc.tags) &&
                    ioc.tags.map((t: string) => (
                      <span
                        key={t}
                        className="rounded-md border border-border bg-secondary px-2 py-0.5 text-xs font-mono"
                      >
                        #{t}
                      </span>
                    ))}
                </div>
                <button
                  type="button"
                  onClick={() => handleDeleteIoc(String(ioc.id))}
                  className="rounded-md p-1.5 text-muted-foreground hover:bg-red-50 hover:text-red-700 dark:hover:bg-red-500/15 dark:hover:text-red-300"
                  aria-label="Delete IOC"
                >
                  <Trash2 className="h-4 w-4" />
                </button>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
