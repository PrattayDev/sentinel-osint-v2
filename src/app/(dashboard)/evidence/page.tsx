"use client";

import React, { useEffect, useState } from "react";
import { Bookmark, ExternalLink } from "lucide-react";
import { FindingsTable, type FindingRow } from "@/components/osint/FindingsTable";
import { formatDateTime } from "@/lib/utils";

export default function EvidenceLibraryPage() {
  const [bookmarkedOnly, setBookmarkedOnly] = useState(false);
  const [findings, setFindings] = useState<FindingRow[]>([]);
  const [sources, setSources] = useState<Array<Record<string, unknown>>>([]);

  async function loadEvidence() {
    const res = await fetch(`/api/evidence?bookmarked=${bookmarkedOnly}`);
    if (res.ok) {
      const d = await res.json();
      setFindings(d.findings ?? []);
      setSources(d.sources ?? []);
    }
  }

  useEffect(() => {
    loadEvidence();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [bookmarkedOnly]);

  async function toggleSourceBookmark(id: string, current: boolean) {
    await fetch("/api/evidence", {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        action: "bookmark_source",
        sourceId: id,
        bookmarked: !current,
      }),
    });
    loadEvidence();
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-extrabold tracking-tight text-foreground">
            Evidence Library & Source Citations (SRCH-06 / SRCH-07)
          </h1>
          <p className="mt-1 text-sm text-muted-foreground">
            Timestamped intelligence findings and SHA-256 hashed upstream source citations.
          </p>
        </div>
        <button
          type="button"
          onClick={() => setBookmarkedOnly(!bookmarkedOnly)}
          className={`inline-flex items-center gap-2 rounded-lg border px-4 py-2 text-xs font-bold transition-all ${
            bookmarkedOnly
              ? "border-amber-400 bg-amber-100 text-amber-950 shadow-sm dark:border-amber-500/40 dark:bg-amber-500/20 dark:text-amber-200"
              : "border-border bg-card text-foreground hover:border-amber-400"
          }`}
        >
          <Bookmark className="h-4 w-4 text-amber-700 dark:text-amber-300" />
          <span>{bookmarkedOnly ? "Showing Bookmarked Only" : "Filter Bookmarked Only"}</span>
        </button>
      </div>

      <FindingsTable findings={findings} onBookmarkChange={loadEvidence} />

      <div className="rounded-2xl border border-border bg-card p-5 space-y-3.5 shadow-sm">
        <h2 className="text-xs font-bold uppercase tracking-wider text-amber-900 dark:text-amber-300">
          Cryptographically Hashed Source Citations ({sources.length})
        </h2>
        <div className="divide-y divide-border text-sm">
          {sources.length === 0 ? (
            <p className="py-4 text-muted-foreground">No citations match the current filter.</p>
          ) : (
            sources.map((s) => (
              <div key={String(s.id)} className="py-3 flex items-center justify-between gap-3">
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <span className="font-mono font-bold text-amber-800 dark:text-amber-300">
                      [{String(s.provider_id)}]
                    </span>
                    <span className="font-semibold truncate">
                      {String(s.citation_label || s.source_name)}
                    </span>
                  </div>
                  <div className="mt-0.5 text-xs font-mono text-muted-foreground">
                    Queried: {formatDateTime(String(s.queried_at))}
                    {Boolean(s.content_hash) && ` • SHA-256: ${String(s.content_hash).slice(0, 24)}…`}
                  </div>
                </div>
                <div className="flex items-center gap-2.5 shrink-0">
                  {Boolean(s.source_url) && (
                    <a
                      href={String(s.source_url)}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex items-center gap-1 font-mono text-xs font-semibold text-amber-800 dark:text-amber-300 hover:underline"
                    >
                      <span>Source</span>
                      <ExternalLink className="h-3.5 w-3.5" />
                    </a>
                  )}
                  <button
                    type="button"
                    onClick={() => toggleSourceBookmark(String(s.id), Boolean(s.bookmarked))}
                    className={`rounded-md p-1.5 ${
                      s.bookmarked
                        ? "bg-amber-100 text-amber-800 dark:bg-amber-500/20 dark:text-amber-300"
                        : "text-muted-foreground hover:bg-secondary"
                    }`}
                    aria-label="Bookmark source citation"
                  >
                    <Bookmark className="h-4 w-4" fill={s.bookmarked ? "currentColor" : "none"} />
                  </button>
                </div>
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
