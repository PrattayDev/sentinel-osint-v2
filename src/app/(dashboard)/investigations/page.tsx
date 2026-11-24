"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import { Trash2, ExternalLink, RefreshCw, Search } from "lucide-react";
import { ProviderStatusBadge } from "@/components/osint/Badges";
import { formatDateTime } from "@/lib/utils";

export default function InvestigationsHistoryPage() {
  const [rows, setRows] = useState<Array<Record<string, unknown>>>([]);
  const [filterType, setFilterType] = useState("all");
  const [query, setQuery] = useState("");
  const [loading, setLoading] = useState(true);

  async function loadRows() {
    setLoading(true);
    const params = new URLSearchParams();
    if (filterType !== "all") params.set("targetType", filterType);
    if (query.trim()) params.set("q", query.trim());
    const res = await fetch(`/api/investigations?${params.toString()}`);
    if (res.ok) {
      const d = await res.json();
      setRows(d.investigations ?? []);
    }
    setLoading(false);
  }

  useEffect(() => {
    loadRows();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [filterType]);

  async function handleDelete(id: string) {
    if (!window.confirm("Permanently hard-delete this investigation and its isolated findings?")) {
      return;
    }
    const res = await fetch(`/api/investigations/${id}`, { method: "DELETE" });
    if (res.ok) {
      setRows((prev) => prev.filter((r) => String(r.id) !== id));
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-extrabold tracking-tight text-foreground">
            Workspace Investigation History
          </h1>
          <p className="mt-1 text-sm text-muted-foreground">
            Saved searches, job statuses, provenance counts, and hard-deletion controls (SRCH-08).
          </p>
        </div>
        <Link
          href="/search"
          className="rounded-lg bg-gradient-to-r from-amber-400 via-amber-500 to-yellow-500 border border-amber-600/30 px-4 py-2.5 text-sm font-bold text-stone-950 shadow-sm hover:from-amber-500 hover:to-amber-400"
        >
          + Launch Investigation
        </Link>
      </div>

      <div className="flex flex-wrap items-center gap-3 rounded-2xl border border-border bg-card p-4 shadow-sm">
        <select
          value={filterType}
          onChange={(e) => setFilterType(e.target.value)}
          aria-label="Filter by indicator type"
          className="rounded-lg border border-input bg-background px-3.5 py-2 text-sm font-medium focus:border-amber-500 focus:outline-none"
        >
          <option value="all">All Indicator Types</option>
          <option value="domain">Domain</option>
          <option value="ip">IP Address</option>
          <option value="url">URL</option>
          <option value="email">Email</option>
          <option value="username">Username</option>
          <option value="phone">Phone</option>
          <option value="hash">File Hash</option>
          <option value="organization">Organization</option>
          <option value="file">Uploaded Media/Document</option>
        </select>

        <div className="relative flex-1 min-w-[220px]">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-amber-700 dark:text-amber-400" />
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && loadRows()}
            placeholder="Filter saved investigations..."
            className="w-full rounded-lg border border-input bg-background pl-9 pr-3.5 py-2 text-sm font-mono focus:border-amber-500 focus:outline-none"
          />
        </div>
        <button
          type="button"
          onClick={loadRows}
          className="inline-flex items-center gap-1.5 rounded-lg border border-border bg-secondary px-3.5 py-2 text-xs font-semibold hover:border-amber-400"
        >
          <RefreshCw className="h-4 w-4 text-amber-700 dark:text-amber-300" />
          <span>Refresh</span>
        </button>
      </div>

      <div className="overflow-x-auto rounded-2xl border border-border bg-card shadow-sm">
        <table className="w-full text-left border-collapse text-sm">
          <thead>
            <tr className="border-b border-border bg-secondary/70 text-xs font-bold uppercase tracking-wider text-foreground/80">
              <th className="px-4 py-3">Target Indicator</th>
              <th className="px-4 py-3">Type</th>
              <th className="px-4 py-3">Status</th>
              <th className="px-4 py-3">Findings</th>
              <th className="px-4 py-3">Scope</th>
              <th className="px-4 py-3">Executed At</th>
              <th className="px-4 py-3 text-right">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-border">
            {loading ? (
              <tr>
                <td colSpan={7} className="px-4 py-10 text-center text-muted-foreground">
                  Loading workspace investigations...
                </td>
              </tr>
            ) : rows.length === 0 ? (
              <tr>
                <td colSpan={7} className="px-4 py-10 text-center text-muted-foreground">
                  No investigations match your filter.
                </td>
              </tr>
            ) : (
              rows.map((inv) => {
                const stats = (inv.summary_stats ?? {}) as Record<string, number>;
                return (
                  <tr key={String(inv.id)} className="hover:bg-amber-50/60 dark:hover:bg-secondary/25">
                    <td className="px-4 py-3.5 font-mono font-bold text-amber-800 dark:text-amber-300">
                      <Link href={`/investigations/${String(inv.id)}`} className="hover:underline">
                        {String(inv.normalized_target)}
                      </Link>
                    </td>
                    <td className="px-4 py-3.5 font-mono uppercase text-xs font-semibold">
                      {String(inv.target_type)}
                    </td>
                    <td className="px-4 py-3.5">
                      <ProviderStatusBadge status={String(inv.status)} />
                    </td>
                    <td className="px-4 py-3.5 font-mono font-semibold">{stats.findingsCount ?? 0}</td>
                    <td className="px-4 py-3.5 max-w-xs truncate text-xs text-muted-foreground">
                      {String(inv.scope_purpose)}
                    </td>
                    <td className="px-4 py-3.5 font-mono text-xs text-muted-foreground whitespace-nowrap">
                      {formatDateTime(String(inv.created_at))}
                    </td>
                    <td className="px-4 py-3.5 text-right space-x-2 whitespace-nowrap">
                      <Link
                        href={`/investigations/${String(inv.id)}`}
                        className="inline-flex items-center gap-1 rounded-md border border-border bg-background px-2.5 py-1.5 text-xs font-semibold hover:border-amber-400"
                      >
                        <ExternalLink className="h-3.5 w-3.5 text-amber-700 dark:text-amber-300" />
                        <span>Open</span>
                      </Link>
                      <button
                        type="button"
                        onClick={() => handleDelete(String(inv.id))}
                        className="inline-flex items-center gap-1 rounded-md border border-border bg-background px-2.5 py-1.5 text-xs text-muted-foreground hover:border-red-400 hover:bg-red-50 hover:text-red-700 dark:hover:bg-red-500/15 dark:hover:text-red-300"
                        aria-label="Delete investigation"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
