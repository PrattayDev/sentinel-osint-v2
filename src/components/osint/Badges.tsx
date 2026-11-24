import React from "react";
import { cn } from "@/lib/utils";

export function ConfidenceBadge({ level }: { level: string }) {
  const styles: Record<string, string> = {
    confirmed:
      "bg-emerald-100 text-emerald-900 border-emerald-300 dark:bg-emerald-500/20 dark:text-emerald-300 dark:border-emerald-500/40",
    high:
      "bg-amber-100 text-amber-950 border-amber-400 dark:bg-amber-500/20 dark:text-amber-200 dark:border-amber-500/40",
    medium:
      "bg-yellow-100 text-yellow-900 border-yellow-400 dark:bg-yellow-500/20 dark:text-yellow-200 dark:border-yellow-500/40",
    low:
      "bg-orange-100 text-orange-900 border-orange-300 dark:bg-orange-500/20 dark:text-orange-300 dark:border-orange-500/40",
    unverified:
      "bg-stone-100 text-stone-700 border-stone-300 dark:bg-stone-500/20 dark:text-stone-300 dark:border-stone-500/40",
  };
  return (
    <span
      className={cn(
        "inline-flex items-center rounded-md border px-2.5 py-0.5 text-xs font-mono font-semibold uppercase tracking-wide",
        styles[level] ?? styles.unverified
      )}
    >
      {level}
    </span>
  );
}

export function SeverityBadge({ severity }: { severity: string }) {
  const styles: Record<string, string> = {
    critical:
      "bg-red-100 text-red-900 border-red-300 dark:bg-red-500/20 dark:text-red-200 dark:border-red-500/40",
    high:
      "bg-orange-100 text-orange-900 border-orange-300 dark:bg-orange-500/20 dark:text-orange-200 dark:border-orange-500/40",
    medium:
      "bg-amber-100 text-amber-950 border-amber-400 dark:bg-amber-500/20 dark:text-amber-200 dark:border-amber-500/40",
    low:
      "bg-yellow-100 text-yellow-900 border-yellow-300 dark:bg-yellow-500/15 dark:text-yellow-200 dark:border-yellow-500/35",
    info:
      "bg-stone-100 text-stone-800 border-stone-300 dark:bg-stone-500/20 dark:text-stone-300 dark:border-stone-500/40",
  };
  return (
    <span
      className={cn(
        "inline-flex items-center rounded-md border px-2.5 py-0.5 text-xs font-semibold uppercase tracking-wide",
        styles[severity] ?? styles.info
      )}
    >
      {severity}
    </span>
  );
}

export function ProviderStatusBadge({ status }: { status: string }) {
  const styles: Record<string, string> = {
    available:
      "bg-emerald-100 text-emerald-900 border-emerald-300 dark:bg-emerald-500/20 dark:text-emerald-300 dark:border-emerald-500/40",
    active:
      "bg-amber-100 text-amber-950 border-amber-400 dark:bg-amber-500/20 dark:text-amber-200 dark:border-amber-500/40",
    completed:
      "bg-emerald-100 text-emerald-900 border-emerald-300 dark:bg-emerald-500/20 dark:text-emerald-300 dark:border-emerald-500/40",
    running:
      "bg-amber-200 text-amber-950 border-amber-500 animate-pulse dark:bg-amber-500/25 dark:text-amber-200 dark:border-amber-400",
    partial:
      "bg-amber-100 text-amber-900 border-amber-300 dark:bg-amber-500/20 dark:text-amber-300 dark:border-amber-500/40",
    rate_limited:
      "bg-orange-100 text-orange-900 border-orange-300 dark:bg-orange-500/20 dark:text-orange-300 dark:border-orange-500/40",
    not_configured:
      "bg-stone-100 text-stone-700 border-stone-300 dark:bg-stone-500/20 dark:text-stone-300 dark:border-stone-500/40",
    draft:
      "bg-stone-100 text-stone-700 border-stone-300 dark:bg-stone-500/20 dark:text-stone-300 dark:border-stone-500/40",
    archived:
      "bg-stone-100 text-stone-700 border-stone-300 dark:bg-stone-500/20 dark:text-stone-300 dark:border-stone-500/40",
    unsupported:
      "bg-stone-100 text-stone-700 border-stone-300 dark:bg-stone-500/20 dark:text-stone-300 dark:border-stone-500/40",
    failed:
      "bg-red-100 text-red-900 border-red-300 dark:bg-red-500/20 dark:text-red-300 dark:border-red-500/40",
    cancelled:
      "bg-stone-100 text-stone-700 border-stone-300 dark:bg-stone-500/20 dark:text-stone-300 dark:border-stone-500/40",
  };
  return (
    <span
      className={cn(
        "inline-flex items-center rounded-md border px-2.5 py-0.5 text-xs font-mono font-semibold uppercase tracking-wide",
        styles[status] ?? styles.not_configured
      )}
    >
      {status.replace(/_/g, " ")}
    </span>
  );
}
