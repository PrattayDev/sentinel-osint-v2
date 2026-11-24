"use client";

import React, { useEffect, useState } from "react";
import { useParams } from "next/navigation";
import Link from "next/link";
import { ArrowLeft, Download, Plus, Link2, AlertTriangle } from "lucide-react";
import { ProviderStatusBadge } from "@/components/osint/Badges";
import { formatDateTime } from "@/lib/utils";

export default function CaseDetailWorkspacePage() {
  const params = useParams<{ id: string }>();
  const [payload, setPayload] = useState<{
    case: Record<string, unknown>;
    investigations: Array<Record<string, unknown>>;
    notes: Array<Record<string, unknown>>;
  } | null>(null);
  const [allInvs, setAllInvs] = useState<Array<Record<string, unknown>>>([]);
  const [selectedInvId, setSelectedInvId] = useState("");
  const [noteText, setNoteText] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);

  async function loadCase() {
    const res = await fetch(`/api/cases/${params.id}`);
    if (!res.ok) {
      setError("Case not found or unauthorized");
      return;
    }
    setPayload(await res.json());
  }

  useEffect(() => {
    loadCase();
    fetch("/api/investigations")
      .then((r) => (r.ok ? r.json() : null))
      .then((d) => {
        if (d?.investigations) setAllInvs(d.investigations);
      });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [params.id]);

  async function updateStatus(status: string) {
    setActionError(null);
    const res = await fetch(`/api/cases/${params.id}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ status }),
    });
    if (!res.ok) {
      const d = await res.json().catch(() => ({}));
      setActionError(d.error || "Failed to update case status.");
      return;
    }
    loadCase();
  }

  async function handleAddNote(e: React.FormEvent) {
    e.preventDefault();
    if (!noteText.trim()) return;
    setActionError(null);
    const res = await fetch(`/api/cases/${params.id}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ addNote: noteText }),
    });
    if (!res.ok) {
      const d = await res.json().catch(() => ({}));
      setActionError(d.error || "Failed to save note.");
      return;
    }
    setNoteText("");
    loadCase();
  }

  async function handleLinkInvestigation(e: React.FormEvent) {
    e.preventDefault();
    if (!selectedInvId) return;
    setActionError(null);
    const res = await fetch(`/api/cases/${params.id}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ linkInvestigationId: selectedInvId }),
    });
    if (!res.ok) {
      const d = await res.json().catch(() => ({}));
      setActionError(d.error || "Failed to attach investigation.");
      return;
    }
    setSelectedInvId("");
    loadCase();
  }

  async function exportCaseReport(format: "pdf" | "json" | "csv" | "stix") {
    setActionError(null);
    const res = await fetch("/api/reports", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ format, caseId: params.id }),
    });
    if (!res.ok) {
      const d = await res.json().catch(() => ({}));
      setActionError(d.error || "Failed to export case report.");
      return;
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `sentinel-case-${params.id.slice(0, 8)}.${format === "stix" ? "stix.json" : format}`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  if (error) {
    return (
      <div className="rounded-xl border border-red-300 bg-red-50 p-4 text-sm text-red-900 dark:border-red-500/40 dark:bg-red-500/10 dark:text-red-200">
        {error}
      </div>
    );
  }

  if (!payload) {
    return <div className="text-sm text-muted-foreground">Loading case workspace...</div>;
  }

  const c = payload.case;
  const timeline = Array.isArray(c.timeline_events)
    ? (c.timeline_events as Array<Record<string, unknown>>)
    : [];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="space-y-1.5">
          <Link
            href="/cases"
            className="inline-flex items-center gap-1.5 text-xs font-semibold text-muted-foreground hover:text-amber-800 dark:hover:text-amber-300"
          >
            <ArrowLeft className="h-4 w-4" />
            <span>Back to Cases</span>
          </Link>
          <div className="flex items-center gap-3">
            <h1 className="text-2xl font-extrabold text-foreground">{String(c.title)}</h1>
            <ProviderStatusBadge status={String(c.status)} />
          </div>
          <p className="text-sm text-muted-foreground">
            Scope: {String(c.scope_notes || "Unspecified")} • Authorization:{" "}
            {String(c.authorization_notes || "Standard Public OSINT")}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <select
            value={String(c.status)}
            onChange={(e) => updateStatus(e.target.value)}
            className="rounded-lg border border-input bg-card px-3 py-2 text-xs font-semibold focus:border-amber-500 focus:outline-none"
          >
            <option value="draft">Draft</option>
            <option value="active">Active</option>
            <option value="completed">Completed</option>
            <option value="archived">Archived</option>
          </select>

          {(["pdf", "json", "csv", "stix"] as const).map((fmt) => (
            <button
              key={fmt}
              type="button"
              onClick={() => exportCaseReport(fmt)}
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

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        {/* Linked Investigations */}
        <div className="lg:col-span-7 rounded-2xl border border-border bg-card p-5 space-y-4 shadow-sm">
          <h2 className="text-xs font-bold uppercase tracking-wider text-amber-900 dark:text-amber-300">
            Linked Case Investigations ({payload.investigations.length})
          </h2>

          <form onSubmit={handleLinkInvestigation} className="flex gap-2.5">
            <select
              value={selectedInvId}
              onChange={(e) => setSelectedInvId(e.target.value)}
              className="flex-1 rounded-lg border border-input bg-background px-3.5 py-2 text-sm font-mono focus:border-amber-500 focus:outline-none"
            >
              <option value="">Select saved workspace investigation to attach...</option>
              {allInvs.map((inv) => (
                <option key={String(inv.id)} value={String(inv.id)}>
                  [{String(inv.target_type)}] {String(inv.normalized_target)}
                </option>
              ))}
            </select>
            <button
              type="submit"
              className="inline-flex items-center gap-1.5 rounded-lg bg-gradient-to-r from-amber-400 via-amber-500 to-yellow-500 border border-amber-600/30 px-4 py-2 text-xs font-bold text-stone-950 shadow-sm hover:from-amber-500 hover:to-amber-400"
            >
              <Link2 className="h-4 w-4" />
              <span>Attach</span>
            </button>
          </form>

          <div className="divide-y divide-border text-sm">
            {payload.investigations.map((inv) => (
              <div key={String(inv.id)} className="py-3 flex items-center justify-between">
                <Link
                  href={`/investigations/${String(inv.id)}`}
                  className="font-mono font-bold text-amber-800 dark:text-amber-300 hover:underline"
                >
                  [{String(inv.target_type).toUpperCase()}] {String(inv.normalized_target)}
                </Link>
                <ProviderStatusBadge status={String(inv.status)} />
              </div>
            ))}
          </div>
        </div>

        {/* Analyst Notes & Timeline */}
        <div className="lg:col-span-5 space-y-5">
          <div className="rounded-2xl border border-border bg-card p-5 space-y-3.5 shadow-sm">
            <h2 className="text-xs font-bold uppercase tracking-wider text-amber-900 dark:text-amber-300">
              Investigator Notes
            </h2>
            <form onSubmit={handleAddNote} className="space-y-2.5">
              <textarea
                rows={3}
                value={noteText}
                onChange={(e) => setNoteText(e.target.value)}
                placeholder="Document verified observations, caveats, or next steps..."
                className="w-full rounded-lg border border-input bg-background p-3 text-sm focus:border-amber-500 focus:outline-none"
              />
              <button
                type="submit"
                className="inline-flex items-center gap-1.5 rounded-lg bg-gradient-to-r from-amber-400 via-amber-500 to-yellow-500 border border-amber-600/30 px-4 py-2 text-xs font-bold text-stone-950 shadow-sm hover:from-amber-500 hover:to-amber-400"
              >
                <Plus className="h-4 w-4" />
                <span>Add Note</span>
              </button>
            </form>
            <div className="divide-y divide-border text-sm max-h-56 overflow-y-auto">
              {payload.notes.map((n) => (
                <div key={String(n.id)} className="py-2.5 space-y-1">
                  <p className="text-foreground whitespace-pre-wrap">{String(n.content)}</p>
                  <div className="text-xs font-mono text-muted-foreground">
                    {String(n.author_email ?? "Analyst")} • {formatDateTime(String(n.created_at))}
                  </div>
                </div>
              ))}
            </div>
          </div>

          <div className="rounded-2xl border border-border bg-card p-5 space-y-3 shadow-sm">
            <h2 className="text-xs font-bold uppercase tracking-wider text-amber-900 dark:text-amber-300">
              Case Chronology Timeline
            </h2>
            <div className="divide-y divide-border text-xs font-mono max-h-52 overflow-y-auto">
              {timeline.map((ev, idx) => (
                <div key={idx} className="py-2">
                  <div className="font-semibold text-amber-800 dark:text-amber-300">
                    {String(ev.event)}
                  </div>
                  <div className="text-muted-foreground">
                    {formatDateTime(String(ev.timestamp))}
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
