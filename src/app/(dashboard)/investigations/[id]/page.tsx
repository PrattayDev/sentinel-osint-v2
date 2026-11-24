"use client";

import React, { useEffect, useState } from "react";
import { useParams, useRouter } from "next/navigation";
import Link from "next/link";
import { Download, GitFork, RefreshCw, XCircle, ArrowLeft, ExternalLink, AlertTriangle } from "lucide-react";
import { ProviderStatusBadge } from "@/components/osint/Badges";
import { FindingsTable, type FindingRow } from "@/components/osint/FindingsTable";
import { formatDateTime } from "@/lib/utils";

export default function InvestigationDetailPage() {
  const params = useParams<{ id: string }>();
  const router = useRouter();
  const [data, setData] = useState<{
    investigation: Record<string, unknown>;
    providerExecutions: Array<Record<string, unknown>>;
    findings: FindingRow[];
    sources: Array<Record<string, unknown>>;
  } | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);

  async function loadDetail() {
    setLoading(true);
    const res = await fetch(`/api/investigations/${params.id}`);
    if (!res.ok) {
      const d = await res.json().catch(() => ({}));
      setError(d.error || "Not found or unauthorized");
      setLoading(false);
      return;
    }
    setData(await res.json());
    setLoading(false);
  }

  useEffect(() => {
    loadDetail();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [params.id]);

  async function triggerAction(action: "cancel" | "rerun") {
    setActionError(null);
    const res = await fetch(`/api/investigations/${params.id}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ action }),
    });
    if (res.ok) {
      const payload = await res.json();
      if (action === "rerun" && payload?.investigation?.id) {
        router.push(`/investigations/${payload.investigation.id}`);
      } else {
        loadDetail();
      }
    } else {
      const d = await res.json().catch(() => ({}));
      setActionError(d.error || `Failed to ${action} investigation.`);
    }
  }

  async function exportArtifact(format: "pdf" | "json" | "csv" | "stix") {
    setActionError(null);
    const res = await fetch("/api/reports", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ format, investigationId: params.id }),
    });
    if (!res.ok) {
      const d = await res.json().catch(() => ({}));
      setActionError(d.error || "Report export failed.");
      return;
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `sentinel-${params.id.slice(0, 8)}.${format === "stix" ? "stix.json" : format}`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  if (loading) {
    return <div className="text-sm text-muted-foreground">Loading investigation record...</div>;
  }

  if (error || !data) {
    return (
      <div className="rounded-xl border border-red-300 bg-red-50 p-4 text-sm text-red-900 dark:border-red-500/40 dark:bg-red-500/10 dark:text-red-200">
        {error || "Investigation unavailable"}
      </div>
    );
  }

  const inv = data.investigation;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="space-y-1.5">
          <Link
            href="/investigations"
            className="inline-flex items-center gap-1.5 text-xs font-semibold text-muted-foreground hover:text-amber-800 dark:hover:text-amber-300"
          >
            <ArrowLeft className="h-4 w-4" />
            <span>Back to Investigations</span>
          </Link>
          <div className="flex items-center gap-3">
            <h1 className="text-2xl font-extrabold font-mono text-amber-800 dark:text-amber-300">
              {String(inv.normalized_target)}
            </h1>
            <ProviderStatusBadge status={String(inv.status)} />
          </div>
          <p className="text-sm text-muted-foreground">
            Scope: {String(inv.scope_purpose)} • Executed: {formatDateTime(String(inv.created_at))}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Link
            href={`/graph?investigationId=${String(inv.id)}`}
            className="inline-flex items-center gap-1.5 rounded-lg border border-amber-400 bg-amber-100 px-3.5 py-2 text-xs font-bold text-amber-950 hover:bg-amber-200 dark:border-amber-500/40 dark:bg-amber-500/20 dark:text-amber-200"
          >
            <GitFork className="h-4 w-4" />
            <span>View Graph</span>
          </Link>
          {(inv.status === "running" || inv.status === "queued") && (
            <button
              type="button"
              onClick={() => triggerAction("cancel")}
              className="inline-flex items-center gap-1.5 rounded-lg border border-red-300 bg-red-50 px-3.5 py-2 text-xs font-semibold text-red-900 dark:border-red-500/40 dark:bg-red-500/10 dark:text-red-200"
            >
              <XCircle className="h-4 w-4" />
              <span>Cancel</span>
            </button>
          )}
          {inv.target_type !== "file" && (
            <button
              type="button"
              onClick={() => triggerAction("rerun")}
              className="inline-flex items-center gap-1.5 rounded-lg border border-border bg-secondary px-3.5 py-2 text-xs font-semibold hover:border-amber-400"
            >
              <RefreshCw className="h-4 w-4 text-amber-700 dark:text-amber-300" />
              <span>Re-run</span>
            </button>
          )}
          {(["pdf", "json", "csv", "stix"] as const).map((fmt) => (
            <button
              key={fmt}
              type="button"
              onClick={() => exportArtifact(fmt)}
              className="inline-flex items-center gap-1.5 rounded-lg border border-border bg-card px-3 py-2 text-xs font-mono font-semibold uppercase hover:border-amber-400"
            >
              <Download className="h-3.5 w-3.5 text-amber-700 dark:text-amber-300" />
              <span>{fmt}</span>
            </button>
          ))}
        </div>
      </div>

      {actionError && (
        <div
          role="alert"
          className="flex items-center gap-2 rounded-xl border border-red-300 bg-red-50 p-3.5 text-sm font-medium text-red-900 dark:border-red-500/40 dark:bg-red-500/10 dark:text-red-200"
        >
          <AlertTriangle className="h-4 w-4 text-red-600 dark:text-red-400 shrink-0" />
          <span>{actionError}</span>
        </div>
      )}

      {/* Provider Telemetry */}
      <div className="rounded-2xl border border-border bg-card p-5 space-y-3.5 shadow-sm">
        <h2 className="text-xs font-bold uppercase tracking-wider text-amber-900 dark:text-amber-300">
          Provider Execution Status
        </h2>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
          {data.providerExecutions.map((pe) => (
            <div
              key={String(pe.id)}
              className="rounded-xl border border-border bg-background p-3.5 text-xs space-y-1.5"
            >
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono text-sm font-bold truncate">{String(pe.provider_id)}</span>
                <ProviderStatusBadge status={String(pe.status)} />
              </div>
              <div className="text-xs font-mono text-muted-foreground">
                Findings: {Number(pe.findings_count ?? 0)} • {Number(pe.duration_ms ?? 0)}ms
              </div>
              {Boolean(pe.error_message) && (
                <div className="text-xs text-amber-800 dark:text-amber-300">
                  {String(pe.error_message)}
                </div>
              )}
            </div>
          ))}
        </div>
      </div>

      <FindingsTable findings={data.findings} />

      {data.sources.length > 0 && (
        <div className="rounded-2xl border border-border bg-card p-5 space-y-3 shadow-sm">
          <h2 className="text-xs font-bold uppercase tracking-wider text-amber-900 dark:text-amber-300">
            Provenance Citations ({data.sources.length})
          </h2>
          <div className="divide-y divide-border text-sm">
            {data.sources.map((s) => (
              <div key={String(s.id)} className="py-2.5 flex items-center justify-between gap-2">
                <div>
                  <span className="font-mono font-bold text-amber-800 dark:text-amber-300 mr-2">
                    [{String(s.provider_id)}]
                  </span>
                  <span>{String(s.citation_label || s.source_name)}</span>
                </div>
                {Boolean(s.source_url) && (
                  <a
                    href={String(s.source_url)}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-1 font-mono text-xs font-semibold text-amber-800 dark:text-amber-300 hover:underline"
                  >
                    <span>Open Source</span>
                    <ExternalLink className="h-3.5 w-3.5" />
                  </a>
                )}
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
