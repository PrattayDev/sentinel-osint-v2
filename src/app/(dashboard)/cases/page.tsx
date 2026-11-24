"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import { Briefcase, Plus, Trash2, AlertTriangle } from "lucide-react";
import { ProviderStatusBadge } from "@/components/osint/Badges";
import { formatDateTime } from "@/lib/utils";

export default function CasesListPage() {
  const [cases, setCases] = useState<Array<Record<string, unknown>>>([]);
  const [title, setTitle] = useState("");
  const [description, setDescription] = useState("");
  const [scopeNotes, setScopeNotes] = useState("");
  const [authorizationNotes, setAuthorizationNotes] = useState("");
  const [status, setStatus] = useState<"draft" | "active" | "completed" | "archived">("active");
  const [filterStatus, setFilterStatus] = useState("all");
  const [caseError, setCaseError] = useState<string | null>(null);

  async function loadCases() {
    const qs = filterStatus !== "all" ? `?status=${filterStatus}` : "";
    const res = await fetch(`/api/cases${qs}`);
    if (res.ok) {
      const d = await res.json();
      setCases(d.cases ?? []);
    }
  }

  useEffect(() => {
    loadCases();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [filterStatus]);

  async function handleCreate(e: React.FormEvent) {
    e.preventDefault();
    setCaseError(null);
    const res = await fetch("/api/cases", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        title,
        description,
        scopeNotes,
        authorizationNotes,
        status,
      }),
    });
    if (res.ok) {
      setTitle("");
      setDescription("");
      setScopeNotes("");
      setAuthorizationNotes("");
      loadCases();
    } else {
      const d = await res.json().catch(() => ({}));
      setCaseError(d.error || "Failed to create case workspace.");
    }
  }

  async function handleDelete(id: string) {
    if (!window.confirm("Hard-delete this case workspace?")) return;
    setCaseError(null);
    const res = await fetch(`/api/cases/${id}`, { method: "DELETE" });
    if (res.ok) {
      loadCases();
    } else {
      const d = await res.json().catch(() => ({}));
      setCaseError(d.error || "Failed to delete case workspace.");
    }
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-extrabold tracking-tight text-foreground">
          Investigation Case Management
        </h1>
        <p className="mt-1 text-sm text-muted-foreground">
          Isolated case workspaces with non-predictable UUIDv4 identifiers, scope/authorization
          attestations, linked investigations, timelines, and case-level report generation.
        </p>
      </div>

      {caseError && (
        <div
          role="alert"
          className="flex items-center gap-2 rounded-xl border border-red-300 bg-red-50 p-3.5 text-sm font-medium text-red-900 dark:border-red-500/40 dark:bg-red-500/10 dark:text-red-200"
        >
          <AlertTriangle className="h-4 w-4 text-red-600 dark:text-red-400 shrink-0" />
          <span>{caseError}</span>
        </div>
      )}

      {/* Create Case Form */}
      <form
        onSubmit={handleCreate}
        className="rounded-2xl border border-border bg-card p-6 space-y-4 shadow-sm"
      >
        <h2 className="text-xs font-bold uppercase tracking-wider text-amber-900 dark:text-amber-300">
          Open New Case Workspace
        </h2>
        <div className="grid grid-cols-1 md:grid-cols-12 gap-3">
          <input
            type="text"
            required
            minLength={3}
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            placeholder="Case Title (e.g., Brand Typosquatting & Phishing Review Q4)"
            className="md:col-span-6 rounded-lg border border-input bg-background px-3.5 py-2.5 text-sm focus:border-amber-500 focus:outline-none"
          />
          <select
            value={status}
            onChange={(e) =>
              setStatus(e.target.value as "draft" | "active" | "completed" | "archived")
            }
            className="md:col-span-3 rounded-lg border border-input bg-background px-3.5 py-2.5 text-sm font-medium focus:border-amber-500 focus:outline-none"
          >
            <option value="draft">Draft</option>
            <option value="active">Active</option>
            <option value="completed">Completed</option>
            <option value="archived">Archived</option>
          </select>
          <button
            type="submit"
            className="md:col-span-3 inline-flex items-center justify-center gap-2 rounded-lg bg-gradient-to-r from-amber-400 via-amber-500 to-yellow-500 border border-amber-600/30 px-4 py-2.5 text-sm font-bold text-stone-950 shadow-sm hover:from-amber-500 hover:to-amber-400"
          >
            <Plus className="h-4 w-4" />
            <span>Create Case</span>
          </button>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          <input
            type="text"
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            placeholder="Case objective summary..."
            className="rounded-lg border border-input bg-background px-3.5 py-2.5 text-sm focus:border-amber-500 focus:outline-none"
          />
          <input
            type="text"
            value={scopeNotes}
            onChange={(e) => setScopeNotes(e.target.value)}
            placeholder="In-scope domains/assets..."
            className="rounded-lg border border-input bg-background px-3.5 py-2.5 text-sm focus:border-amber-500 focus:outline-none"
          />
          <input
            type="text"
            value={authorizationNotes}
            onChange={(e) => setAuthorizationNotes(e.target.value)}
            placeholder="Authorization reference / ticket..."
            className="rounded-lg border border-input bg-background px-3.5 py-2.5 text-sm focus:border-amber-500 focus:outline-none"
          />
        </div>
      </form>

      {/* Filter & Case Cards */}
      <div className="flex flex-wrap items-center gap-2">
        {(["all", "draft", "active", "completed", "archived"] as const).map((st) => (
          <button
            key={st}
            type="button"
            onClick={() => setFilterStatus(st)}
            className={`rounded-lg px-3.5 py-1.5 text-xs font-bold uppercase transition-all ${
              filterStatus === st
                ? "bg-amber-100 text-amber-950 border border-amber-400 shadow-sm dark:bg-amber-500/20 dark:text-amber-200 dark:border-amber-500/40"
                : "border border-border bg-card text-muted-foreground hover:text-foreground"
            }`}
          >
            {st}
          </button>
        ))}
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {cases.length === 0 ? (
          <div className="col-span-2 rounded-2xl border border-border bg-card p-10 text-center text-sm text-muted-foreground shadow-sm">
            No cases found in this status view.
          </div>
        ) : (
          cases.map((c) => (
            <div
              key={String(c.id)}
              className="rounded-2xl border border-border bg-card p-5 flex flex-col justify-between space-y-3.5 shadow-sm hover:border-amber-400/80 transition-colors"
            >
              <div className="space-y-1.5">
                <div className="flex items-center justify-between gap-2">
                  <Link
                    href={`/cases/${String(c.id)}`}
                    className="flex items-center gap-2.5 text-base font-bold text-foreground hover:text-amber-800 dark:hover:text-amber-300"
                  >
                    <Briefcase className="h-4 w-4 text-amber-700 dark:text-amber-300 shrink-0" />
                    <span>{String(c.title)}</span>
                  </Link>
                  <ProviderStatusBadge status={String(c.status)} />
                </div>
                {Boolean(c.description) && (
                  <p className="text-sm text-muted-foreground">{String(c.description)}</p>
                )}
              </div>

              <div className="flex items-center justify-between border-t border-border pt-3 text-xs font-mono text-muted-foreground">
                <span>
                  Investigations: {Number(c.linked_investigations_count ?? 0)} • Notes:{" "}
                  {Number(c.notes_count ?? 0)}
                </span>
                <div className="flex items-center gap-2.5">
                  <span>{formatDateTime(String(c.updated_at)).slice(0, 10)}</span>
                  <button
                    type="button"
                    onClick={() => handleDelete(String(c.id))}
                    className="rounded p-1 text-muted-foreground hover:bg-red-50 hover:text-red-700 dark:hover:bg-red-500/15 dark:hover:text-red-300"
                    aria-label="Delete case"
                  >
                    <Trash2 className="h-4 w-4" />
                  </button>
                </div>
              </div>
            </div>
          ))
        )}
      </div>
    </div>
  );
}
