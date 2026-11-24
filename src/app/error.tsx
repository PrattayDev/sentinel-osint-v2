"use client";

import React from "react";
import Link from "next/link";
import { AlertTriangle, RefreshCw, Home } from "lucide-react";

export default function GlobalErrorPage({
  error,
  reset,
}: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  return (
    <div className="min-h-screen flex items-center justify-center bg-background sentinel-grid-bg p-6">
      <div className="w-full max-w-lg rounded-2xl border border-amber-300 bg-card p-8 shadow-xl space-y-5 text-center">
        <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-xl bg-red-100 text-red-700 dark:bg-red-500/20 dark:text-red-300">
          <AlertTriangle className="h-6 w-6" />
        </div>
        <div className="space-y-2">
          <h1 className="text-xl font-extrabold tracking-tight text-foreground">
            Something went wrong
          </h1>
          <p className="text-sm text-muted-foreground leading-relaxed">
            An unexpected application error occurred while rendering this workspace view. Your
            persisted investigation data remains safe.
          </p>
          {error.digest && (
            <p className="text-xs font-mono text-muted-foreground">Error Digest: {error.digest}</p>
          )}
        </div>
        <div className="flex flex-wrap items-center justify-center gap-3 pt-2">
          <button
            type="button"
            onClick={() => reset()}
            className="inline-flex items-center gap-2 rounded-lg bg-gradient-to-r from-amber-400 via-amber-500 to-yellow-500 border border-amber-600/30 px-4 py-2.5 text-sm font-bold text-stone-950 shadow-sm hover:from-amber-500 hover:to-amber-400"
          >
            <RefreshCw className="h-4 w-4" />
            <span>Try Again</span>
          </button>
          <Link
            href="/"
            className="inline-flex items-center gap-2 rounded-lg border border-border bg-secondary px-4 py-2.5 text-sm font-semibold text-foreground hover:border-amber-400"
          >
            <Home className="h-4 w-4 text-amber-700 dark:text-amber-300" />
            <span>Return to Overview</span>
          </Link>
        </div>
      </div>
    </div>
  );
}
