"use client";

import React, { useEffect, useState } from "react";
import { Download, FileSpreadsheet, AlertTriangle } from "lucide-react";
import { formatDateTime } from "@/lib/utils";

export default function ReportsWorkspacePage() {
  const [reports, setReports] = useState<Array<Record<string, unknown>>>([]);
  const [investigations, setInvestigations] = useState<Array<Record<string, unknown>>>([]);
  const [cases, setCases] = useState<Array<Record<string, unknown>>>([]);
  const [sourceMode, setSourceMode] = useState<"investigation" | "case">("investigation");
  const [selectedId, setSelectedId] = useState("");
  const [customTitle, setCustomTitle] = useState("");
  const [generating, setGenerating] = useState(false);
  const [exportError, setExportError] = useState<string | null>(null);

  async function loadAll() {
    const [repRes, invRes, caseRes] = await Promise.all([
      fetch("/api/reports"),
      fetch("/api/investigations"),
      fetch("/api/cases"),
    ]);
    if (repRes.ok) setReports((await repRes.json()).reports ?? []);
    if (invRes.ok) setInvestigations((await invRes.json()).investigations ?? []);
    if (caseRes.ok) setCases((await caseRes.json()).cases ?? []);
  }

  useEffect(() => {
    loadAll();
  }, []);

  async function generateReport(format: "pdf" | "json" | "csv" | "stix") {
    if (!selectedId) return;
    setGenerating(true);
    setExportError(null);
    try {
      const res = await fetch("/api/reports", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          format,
          ...(sourceMode === "investigation"
            ? { investigationId: selectedId }
            : { caseId: selectedId }),
          title: customTitle.trim() || undefined,
        }),
      });
      if (!res.ok) {
        const d = await res.json().catch(() => ({}));
        setExportError(d.error || "Report generation failed.");
        return;
      }
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `sentinel-report.${format === "stix" ? "stix.json" : format}`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      loadAll();
    } catch (err) {
      setExportError((err as Error).message || "Network error generating report.");
    } finally {
      setGenerating(false);
    }
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-extrabold tracking-tight text-foreground">
          Intelligence Reporting & Export Engine
        </h1>
        <p className="mt-1.5 text-sm leading-relaxed text-muted-foreground max-w-4xl">
          Generates verifiable multi-section PDF reports, structured JSON, formula-injection-safe
          CSV spreadsheets, and OASIS STIX 2.1 indicator bundles. Failed or unconfigured checks are
          explicitly documented—never fabricated.
        </p>
      </div>

      {exportError && (
        <div
          role="alert"
          className="flex items-center gap-2 rounded-xl border border-red-300 bg-red-50 p-3.5 text-sm font-medium text-red-900 dark:border-red-500/40 dark:bg-red-500/10 dark:text-red-200"
        >
          <AlertTriangle className="h-4 w-4 text-red-600 dark:text-red-400 shrink-0" />
          <span>{exportError}</span>
        </div>
      )}

      <div className="rounded-2xl border border-border bg-card p-6 space-y-5 shadow-sm">
        <div className="flex flex-wrap gap-2.5">
          <button
            type="button"
            onClick={() => {
              setSourceMode("investigation");
              setSelectedId("");
            }}
            className={`rounded-lg px-4 py-2 text-sm font-bold transition-all ${
              sourceMode === "investigation"
                ? "bg-amber-100 text-amber-950 border border-amber-400 shadow-sm dark:bg-amber-500/20 dark:text-amber-200 dark:border-amber-500/40"
                : "border border-border bg-background text-muted-foreground hover:text-foreground"
            }`}
          >
            From Single Investigation
          </button>
          <button
            type="button"
            onClick={() => {
              setSourceMode("case");
              setSelectedId("");
            }}
            className={`rounded-lg px-4 py-2 text-sm font-bold transition-all ${
              sourceMode === "case"
                ? "bg-amber-100 text-amber-950 border border-amber-400 shadow-sm dark:bg-amber-500/20 dark:text-amber-200 dark:border-amber-500/40"
                : "border border-border bg-background text-muted-foreground hover:text-foreground"
            }`}
          >
            From Multi-Investigation Case
          </button>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <select
            value={selectedId}
            onChange={(e) => setSelectedId(e.target.value)}
            className="rounded-lg border border-input bg-background px-3.5 py-2.5 text-sm font-mono focus:border-amber-500 focus:outline-none"
          >
            <option value="">
              Select {sourceMode === "investigation" ? "Investigation" : "Case"}...
            </option>
            {(sourceMode === "investigation" ? investigations : cases).map((item) => (
              <option key={String(item.id)} value={String(item.id)}>
                {sourceMode === "investigation"
                  ? `[${String(item.target_type)}] ${String(item.normalized_target)}`
                  : String(item.title)}
              </option>
            ))}
          </select>

          <input
            type="text"
            value={customTitle}
            onChange={(e) => setCustomTitle(e.target.value)}
            placeholder="Optional custom report title..."
            className="rounded-lg border border-input bg-background px-3.5 py-2.5 text-sm focus:border-amber-500 focus:outline-none"
          />
        </div>

        <div className="flex flex-wrap items-center gap-3">
          {(
            [
              { fmt: "pdf", label: "Export Professional PDF" },
              { fmt: "json", label: "Export Structured JSON" },
              { fmt: "csv", label: "Export Formula-Safe CSV" },
              { fmt: "stix", label: "Export OASIS STIX 2.1" },
            ] as const
          ).map((btn) => (
            <button
              key={btn.fmt}
              type="button"
              disabled={!selectedId || generating}
              onClick={() => generateReport(btn.fmt)}
              className="inline-flex items-center gap-2 rounded-lg bg-gradient-to-r from-amber-400 via-amber-500 to-yellow-500 border border-amber-600/30 px-4 py-2.5 text-xs font-bold text-stone-950 shadow-sm hover:from-amber-500 hover:to-amber-400 disabled:opacity-40 transition-all"
            >
              <Download className="h-4 w-4" />
              <span>{btn.label}</span>
            </button>
          ))}
        </div>
      </div>

      {/* Generated Reports Ledger */}
      <div className="rounded-2xl border border-border bg-card p-5 space-y-3.5 shadow-sm">
        <h2 className="text-xs font-bold uppercase tracking-wider text-amber-900 dark:text-amber-300">
          Generated Workspace Reports ({reports.length})
        </h2>
        <div className="divide-y divide-border text-sm">
          {reports.length === 0 ? (
            <p className="py-4 text-muted-foreground">No reports generated yet.</p>
          ) : (
            reports.map((r) => (
              <div key={String(r.id)} className="py-3 flex items-center justify-between gap-3">
                <div className="flex items-center gap-3 min-w-0">
                  <FileSpreadsheet className="h-5 w-5 text-amber-700 dark:text-amber-300 shrink-0" />
                  <div className="truncate">
                    <div className="font-semibold text-foreground truncate">{String(r.title)}</div>
                    <div className="text-xs text-muted-foreground truncate">
                      Scope: {String(r.scope_summary || "N/A")}
                    </div>
                  </div>
                </div>
                <span className="font-mono text-xs text-muted-foreground shrink-0">
                  {formatDateTime(String(r.created_at))}
                </span>
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
