import React from "react";
import Link from "next/link";
import { Shield, Home, Search } from "lucide-react";

export default function NotFoundPage() {
  return (
    <div className="min-h-screen flex items-center justify-center bg-background sentinel-grid-bg p-6">
      <div className="w-full max-w-lg rounded-2xl border border-amber-300 bg-card p-8 shadow-xl space-y-5 text-center">
        <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-xl bg-gradient-to-br from-amber-400 to-yellow-500 text-stone-950 shadow-sm">
          <Shield className="h-6 w-6" />
        </div>
        <div className="space-y-2">
          <div className="text-xs font-mono font-bold uppercase tracking-widest text-amber-800 dark:text-amber-300">
            HTTP 404 // Resource Not Found
          </div>
          <h1 className="text-2xl font-extrabold tracking-tight text-foreground">
            Investigation Route Not Found
          </h1>
          <p className="text-sm text-muted-foreground leading-relaxed">
            The requested page or workspace record does not exist, or you do not have access to it.
          </p>
        </div>
        <div className="flex flex-wrap items-center justify-center gap-3 pt-2">
          <Link
            href="/"
            className="inline-flex items-center gap-2 rounded-lg bg-gradient-to-r from-amber-400 via-amber-500 to-yellow-500 border border-amber-600/30 px-4 py-2.5 text-sm font-bold text-stone-950 shadow-sm hover:from-amber-500 hover:to-amber-400"
          >
            <Home className="h-4 w-4" />
            <span>Workspace Overview</span>
          </Link>
          <Link
            href="/search"
            className="inline-flex items-center gap-2 rounded-lg border border-border bg-secondary px-4 py-2.5 text-sm font-semibold text-foreground hover:border-amber-400"
          >
            <Search className="h-4 w-4 text-amber-700 dark:text-amber-300" />
            <span>Universal Search</span>
          </Link>
        </div>
      </div>
    </div>
  );
}
