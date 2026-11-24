"use client";

import React, { useMemo, useState } from "react";
import {
  useReactTable,
  getCoreRowModel,
  getFilteredRowModel,
  getSortedRowModel,
  flexRender,
  createColumnHelper,
  type SortingState,
} from "@tanstack/react-table";
import { Bookmark, ChevronDown, ChevronRight, ArrowUpDown, Eye, Search } from "lucide-react";
import { ConfidenceBadge, SeverityBadge } from "@/components/osint/Badges";
import { formatDateTime } from "@/lib/utils";

export interface FindingRow {
  id: string;
  investigation_id?: string;
  provider_id: string;
  module: string;
  feature_code: string;
  category: string;
  title: string;
  summary: string;
  severity: string;
  confidence: string;
  sensitivity: string;
  attributes: Record<string, unknown>;
  bookmarked?: boolean;
  observed_at: string;
  queried_at: string;
}

const columnHelper = createColumnHelper<FindingRow>();

export function FindingsTable({
  findings,
  onBookmarkChange,
}: {
  findings: FindingRow[];
  onBookmarkChange?: () => void;
}) {
  const [sorting, setSorting] = useState<SortingState>([]);
  const [globalFilter, setGlobalFilter] = useState("");
  const [expandedIds, setExpandedIds] = useState<Record<string, boolean>>({});
  const [revealedGeo, setRevealedGeo] = useState<Record<string, Record<string, unknown>>>({});
  const [localBookmarks, setLocalBookmarks] = useState<Record<string, boolean>>({});
  const [actionError, setActionError] = useState<string | null>(null);

  async function toggleBookmark(row: FindingRow) {
    const current = localBookmarks[row.id] ?? Boolean(row.bookmarked);
    const next = !current;
    setActionError(null);
    setLocalBookmarks((prev) => ({ ...prev, [row.id]: next }));
    try {
      const res = await fetch("/api/evidence", {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          action: "bookmark_finding",
          findingId: row.id,
          bookmarked: next,
        }),
      });
      if (!res.ok) {
        setLocalBookmarks((prev) => ({ ...prev, [row.id]: current }));
        const data = await res.json().catch(() => ({}));
        setActionError(data.error || "Failed to update bookmark.");
        return;
      }
      onBookmarkChange?.();
    } catch {
      setLocalBookmarks((prev) => ({ ...prev, [row.id]: current }));
      setActionError("Network error while saving bookmark.");
    }
  }

  async function handleRevealGeo(findingId: string) {
    const justification = window.prompt(
      "Enter authorized investigative justification to reveal redacted EXIF GPS coordinates (logged to audit trail):"
    );
    if (!justification || justification.trim().length < 5) return;
    setActionError(null);
    try {
      const res = await fetch("/api/evidence", {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          action: "reveal_geolocation",
          findingId,
          justification,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setActionError(data.error || "Failed to reveal geolocation metadata.");
        return;
      }
      setRevealedGeo((prev) => ({ ...prev, [findingId]: data.revealed }));
    } catch {
      setActionError("Network error while requesting authorized geolocation reveal.");
    }
  }

  const columns = useMemo(
    () => [
      columnHelper.display({
        id: "expand",
        header: () => null,
        cell: ({ row }) => {
          const isExp = Boolean(expandedIds[row.original.id]);
          return (
            <button
              type="button"
              onClick={() =>
                setExpandedIds((p) => ({ ...p, [row.original.id]: !isExp }))
              }
              className="rounded-md p-1.5 text-muted-foreground hover:bg-amber-100 hover:text-amber-900 dark:hover:bg-amber-500/20 dark:hover:text-amber-300 transition-colors"
              aria-label="Toggle finding attributes"
            >
              {isExp ? <ChevronDown className="h-4 w-4" /> : <ChevronRight className="h-4 w-4" />}
            </button>
          );
        },
      }),
      columnHelper.accessor("feature_code", {
        header: "Code",
        cell: (info) => (
          <span className="inline-flex rounded-md border border-amber-300 bg-amber-100/90 px-2 py-0.5 font-mono text-xs font-bold text-amber-950 dark:border-amber-500/40 dark:bg-amber-500/20 dark:text-amber-200">
            {info.getValue()}
          </span>
        ),
      }),
      columnHelper.accessor("severity", {
        header: "Severity",
        cell: (info) => <SeverityBadge severity={info.getValue()} />,
      }),
      columnHelper.accessor("confidence", {
        header: "Confidence",
        cell: (info) => <ConfidenceBadge level={info.getValue()} />,
      }),
      columnHelper.accessor("title", {
        header: "Intelligence Finding",
        cell: ({ row }) => (
          <div className="max-w-xl">
            <div className="text-sm font-semibold text-foreground">{row.original.title}</div>
            <div className="mt-1 text-xs leading-relaxed text-muted-foreground line-clamp-2">
              {row.original.summary}
            </div>
          </div>
        ),
      }),
      columnHelper.accessor("provider_id", {
        header: "Source Adapter",
        cell: (info) => (
          <span className="inline-flex rounded-md border border-border bg-secondary px-2.5 py-0.5 font-mono text-xs font-medium text-foreground">
            {info.getValue()}
          </span>
        ),
      }),
      columnHelper.accessor("observed_at", {
        header: "Observed",
        cell: (info) => (
          <span className="font-mono text-xs text-muted-foreground whitespace-nowrap">
            {formatDateTime(info.getValue())}
          </span>
        ),
      }),
      columnHelper.display({
        id: "actions",
        header: "Save",
        cell: ({ row }) => {
          const isSaved = localBookmarks[row.original.id] ?? Boolean(row.original.bookmarked);
          return (
            <button
              type="button"
              onClick={() => toggleBookmark(row.original)}
              className={`p-1.5 rounded-md transition-colors ${
                isSaved
                  ? "bg-amber-100 text-amber-800 dark:bg-amber-500/20 dark:text-amber-300"
                  : "text-muted-foreground hover:bg-secondary hover:text-foreground"
              }`}
              aria-label="Bookmark finding"
              title="Bookmark to Evidence Library"
            >
              <Bookmark className="h-4 w-4" fill={isSaved ? "currentColor" : "none"} />
            </button>
          );
        },
      }),
    ],
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [expandedIds, localBookmarks]
  );

  const table = useReactTable({
    data: findings,
    columns,
    state: { sorting, globalFilter },
    onSortingChange: setSorting,
    onGlobalFilterChange: setGlobalFilter,
    getCoreRowModel: getCoreRowModel(),
    getSortedRowModel: getSortedRowModel(),
    getFilteredRowModel: getFilteredRowModel(),
  });

  return (
    <div className="space-y-3.5">
      {actionError && (
        <div
          role="alert"
          className="rounded-lg border border-red-300 bg-red-50 px-3.5 py-2.5 text-xs font-medium text-red-900 dark:border-red-500/40 dark:bg-red-500/10 dark:text-red-200"
        >
          {actionError}
        </div>
      )}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="relative w-full sm:w-96">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-amber-700 dark:text-amber-400" />
          <input
            type="text"
            value={globalFilter ?? ""}
            onChange={(e) => setGlobalFilter(e.target.value)}
            placeholder="Filter findings by keyword, code, provider, or verdict..."
            className="w-full rounded-lg border border-input bg-card pl-9 pr-3.5 py-2 text-sm text-foreground placeholder:text-muted-foreground focus:border-amber-500 focus:ring-2 focus:ring-amber-400/35 focus:outline-none shadow-sm"
          />
        </div>
        <span className="text-xs font-mono font-medium text-muted-foreground">
          Showing {table.getRowModel().rows.length} of {findings.length} finding(s)
        </span>
      </div>

      <div className="overflow-x-auto rounded-xl border border-border bg-card shadow-sm">
        <table className="w-full text-left border-collapse">
          <thead>
            {table.getHeaderGroups().map((hg) => (
              <tr key={hg.id} className="border-b border-border bg-secondary/70">
                {hg.headers.map((header) => (
                  <th
                    key={header.id}
                    className="px-3.5 py-3 text-xs font-bold uppercase tracking-wider text-foreground/80"
                  >
                    {header.isPlaceholder ? null : (
                      <button
                        type="button"
                        onClick={header.column.getToggleSortingHandler()}
                        className="inline-flex items-center gap-1.5 hover:text-amber-800 dark:hover:text-amber-300"
                      >
                        {flexRender(header.column.columnDef.header, header.getContext())}
                        {header.column.getCanSort() && <ArrowUpDown className="h-3.5 w-3.5 opacity-60" />}
                      </button>
                    )}
                  </th>
                ))}
              </tr>
            ))}
          </thead>
          <tbody className="divide-y divide-border">
            {table.getRowModel().rows.length === 0 ? (
              <tr>
                <td
                  colSpan={columns.length}
                  className="px-4 py-10 text-center text-sm text-muted-foreground"
                >
                  No findings match the current filter.
                </td>
              </tr>
            ) : (
              table.getRowModel().rows.map((row) => {
                const isExpanded = Boolean(expandedIds[row.original.id]);
                const isGeoRedacted =
                  row.original.sensitivity === "sensitive_redacted" &&
                  row.original.feature_code === "IMG-09";
                return (
                  <React.Fragment key={row.id}>
                    <tr className="hover:bg-amber-50/60 dark:hover:bg-secondary/30 transition-colors">
                      {row.getVisibleCells().map((cell) => (
                        <td key={cell.id} className="px-3.5 py-3 align-top">
                          {flexRender(cell.column.columnDef.cell, cell.getContext())}
                        </td>
                      ))}
                    </tr>
                    {isExpanded && (
                      <tr className="bg-secondary/35">
                        <td colSpan={columns.length} className="px-6 py-4 space-y-3">
                          <div className="text-sm text-foreground leading-relaxed">
                            {row.original.summary}
                          </div>
                          {isGeoRedacted && (
                            <div className="flex flex-wrap items-center gap-3 rounded-lg border border-amber-400 bg-amber-50 p-3 text-xs text-amber-950 dark:border-amber-500/40 dark:bg-amber-500/10 dark:text-amber-200">
                              <span className="font-medium">
                                Sensitive EXIF Geolocation is hidden by default to protect privacy.
                              </span>
                              {revealedGeo[row.original.id] ? (
                                <span className="font-mono font-bold text-amber-900 dark:text-amber-300">
                                  Coords: {JSON.stringify(revealedGeo[row.original.id])}
                                </span>
                              ) : (
                                <button
                                  type="button"
                                  onClick={() => handleRevealGeo(row.original.id)}
                                  className="inline-flex items-center gap-1.5 rounded-md bg-gradient-to-r from-amber-400 to-yellow-500 px-3 py-1.5 text-xs font-bold text-stone-950 shadow-sm hover:from-amber-500 hover:to-amber-400"
                                >
                                  <Eye className="h-3.5 w-3.5" />
                                  Authorized Reveal
                                </button>
                              )}
                            </div>
                          )}
                          <pre className="max-h-72 overflow-auto rounded-lg border border-border bg-background p-3.5 font-mono text-xs text-foreground/90">
                            {JSON.stringify(row.original.attributes, null, 2)}
                          </pre>
                        </td>
                      </tr>
                    )}
                  </React.Fragment>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
