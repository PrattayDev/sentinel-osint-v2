"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  ResponsiveContainer,
  CartesianGrid,
} from "recharts";
import {
  Activity,
  CheckCircle2,
  AlertOctagon,
  Clock,
  Globe,
  Network,
  UserCheck,
  ShieldAlert,
  FileSearch,
  Briefcase,
  ArrowRight,
} from "lucide-react";
import {
  ConfidenceBadge,
  ProviderStatusBadge,
  SeverityBadge,
} from "@/components/osint/Badges";
import { formatDateTime } from "@/lib/utils";

interface DashboardPayload {
  runtime: {
    databaseBackend: string;
    workerMode: string;
    aiAvailable: boolean;
  };
  metrics: {
    totalInvestigations: number;
    activeJobs: number;
    completedInvestigations: number;
    failedAndPartialJobs: number;
    investigationsByType: Array<{ type: string; count: number }>;
    recentFindings: Array<Record<string, unknown>>;
    savedCases: Array<Record<string, unknown>>;
    usageLast24h: Array<{ providerId: string; calls24h: number }>;
    recentActivity: Array<Record<string, unknown>>;
  };
  providers: Array<{
    id: string;
    name: string;
    status: "available" | "not_configured";
    requiresApiKey: boolean;
  }>;
}

export default function OverviewDashboardPage() {
  const [data, setData] = useState<DashboardPayload | null>(null);
  const [loading, setLoading] = useState(true);
  const [errMsg, setErrMsg] = useState<string | null>(null);

  useEffect(() => {
    fetch("/api/dashboard")
      .then(async (res) => {
        if (!res.ok) throw new Error("Failed to load telemetry");
        return res.json();
      })
      .then((d) => setData(d))
      .catch((e) => setErrMsg(e.message))
      .finally(() => setLoading(false));
  }, []);

  if (loading) {
    return (
      <div className="space-y-5 animate-pulse">
        <div className="h-8 w-72 rounded-lg bg-card border border-border" />
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
          {[1, 2, 3, 4].map((i) => (
            <div key={i} className="h-28 rounded-2xl bg-card border border-border" />
          ))}
        </div>
        <div className="h-72 rounded-2xl bg-card border border-border" />
      </div>
    );
  }

  if (errMsg || !data) {
    return (
      <div className="rounded-xl border border-red-300 bg-red-50 p-4 text-sm text-red-900 dark:border-red-500/40 dark:bg-red-500/10 dark:text-red-200">
        {errMsg || "Telemetry unavailable"}
      </div>
    );
  }

  const { metrics, providers } = data;
  const availableProviders = providers.filter((p) => p.status === "available").length;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-extrabold tracking-tight text-foreground">
            Intelligence Operations Overview
          </h1>
          <p className="mt-1 text-sm text-muted-foreground">
            Live workspace metrics backed by PostgreSQL Row Level Security (
            <span className="font-mono font-semibold text-amber-800 dark:text-amber-300">
              {data.runtime.databaseBackend}
            </span>
            ).
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Link
            href="/search"
            className="inline-flex items-center gap-2 rounded-lg bg-gradient-to-r from-amber-400 via-amber-500 to-yellow-500 border border-amber-600/30 px-4 py-2.5 text-sm font-bold text-stone-950 shadow-sm hover:from-amber-500 hover:to-amber-400 transition-all"
          >
            <span>New Universal Investigation</span>
            <ArrowRight className="h-4 w-4" />
          </Link>
        </div>
      </div>

      {/* KPI Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="rounded-2xl border border-border bg-card p-5 shadow-sm">
          <div className="flex items-center justify-between text-xs font-semibold uppercase tracking-wide text-muted-foreground">
            <span>Total Investigations</span>
            <span className="rounded-lg bg-amber-100 p-2 text-amber-800 dark:bg-amber-500/20 dark:text-amber-300">
              <Activity className="h-4 w-4" />
            </span>
          </div>
          <div className="mt-2.5 text-3xl font-extrabold font-mono text-foreground">
            {metrics.totalInvestigations}
          </div>
        </div>

        <div className="rounded-2xl border border-border bg-card p-5 shadow-sm">
          <div className="flex items-center justify-between text-xs font-semibold uppercase tracking-wide text-muted-foreground">
            <span>Active Jobs</span>
            <span className="rounded-lg bg-yellow-100 p-2 text-yellow-800 dark:bg-yellow-500/20 dark:text-yellow-300">
              <Clock className="h-4 w-4" />
            </span>
          </div>
          <div className="mt-2.5 text-3xl font-extrabold font-mono text-foreground">
            {metrics.activeJobs}
          </div>
        </div>

        <div className="rounded-2xl border border-border bg-card p-5 shadow-sm">
          <div className="flex items-center justify-between text-xs font-semibold uppercase tracking-wide text-muted-foreground">
            <span>Completed Investigations</span>
            <span className="rounded-lg bg-emerald-100 p-2 text-emerald-800 dark:bg-emerald-500/20 dark:text-emerald-300">
              <CheckCircle2 className="h-4 w-4" />
            </span>
          </div>
          <div className="mt-2.5 text-3xl font-extrabold font-mono text-emerald-700 dark:text-emerald-400">
            {metrics.completedInvestigations}
          </div>
        </div>

        <div className="rounded-2xl border border-border bg-card p-5 shadow-sm">
          <div className="flex items-center justify-between text-xs font-semibold uppercase tracking-wide text-muted-foreground">
            <span>Failed / Partial Jobs</span>
            <span className="rounded-lg bg-orange-100 p-2 text-orange-800 dark:bg-orange-500/20 dark:text-orange-300">
              <AlertOctagon className="h-4 w-4" />
            </span>
          </div>
          <div className="mt-2.5 text-3xl font-extrabold font-mono text-amber-800 dark:text-amber-300">
            {metrics.failedAndPartialJobs}
          </div>
        </div>
      </div>

      {/* Investigation Shortcuts */}
      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-3.5">
        {[
          { label: "Domain & DNS", href: "/domain", icon: Globe },
          { label: "IP & ASN Network", href: "/network", icon: Network },
          { label: "Identity & Mail", href: "/identity", icon: UserCheck },
          { label: "Threat & Hashes", href: "/threat", icon: ShieldAlert },
          { label: "Media Forensics", href: "/media", icon: FileSearch },
        ].map((s) => {
          const Icon = s.icon;
          return (
            <Link
              key={s.href}
              href={s.href}
              className="flex items-center gap-3 rounded-xl border border-border bg-card p-4 text-sm font-bold text-foreground shadow-sm hover:border-amber-400 hover:bg-amber-50/80 dark:hover:bg-amber-500/15 transition-all"
            >
              <span className="flex h-8 w-8 items-center justify-center rounded-lg bg-amber-100 text-amber-800 dark:bg-amber-500/20 dark:text-amber-300 shrink-0">
                <Icon className="h-4 w-4" />
              </span>
              <span>{s.label}</span>
            </Link>
          );
        })}
      </div>

      {/* Chart + Provider Availability */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <div className="lg:col-span-7 rounded-2xl border border-border bg-card p-5 space-y-3.5 shadow-sm">
          <h2 className="text-xs font-bold uppercase tracking-wider text-amber-900 dark:text-amber-300">
            Investigations by Indicator Type
          </h2>
          {metrics.investigationsByType.length === 0 ? (
            <div className="h-56 flex items-center justify-center text-sm text-muted-foreground">
              No investigations recorded yet. Launch an investigation to populate distribution metrics.
            </div>
          ) : (
            <div className="h-60 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={metrics.investigationsByType}>
                  <CartesianGrid strokeDasharray="3 3" stroke="rgba(180,140,70,0.22)" />
                  <XAxis dataKey="type" stroke="#78716c" fontSize={12} />
                  <YAxis allowDecimals={false} stroke="#78716c" fontSize={12} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: "#fffdf7",
                      borderColor: "#f59e0b",
                      borderRadius: "8px",
                      color: "#1c1917",
                      fontSize: "13px",
                      fontWeight: 600,
                    }}
                  />
                  <Bar dataKey="count" fill="#f59e0b" radius={[6, 6, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>

        <div className="lg:col-span-5 rounded-2xl border border-border bg-card p-5 space-y-3.5 shadow-sm">
          <div className="flex items-center justify-between">
            <h2 className="text-xs font-bold uppercase tracking-wider text-amber-900 dark:text-amber-300">
              Provider Availability & 24h Usage ({availableProviders}/{providers.length} Ready)
            </h2>
            <Link
              href="/integrations"
              className="text-xs font-bold text-amber-800 dark:text-amber-300 hover:underline"
            >
              Configure
            </Link>
          </div>
          <div className="max-h-60 overflow-y-auto divide-y divide-border pr-1">
            {providers.map((p) => {
              const calls =
                metrics.usageLast24h.find((u) => u.providerId === p.id)?.calls24h ?? 0;
              return (
                <div
                  key={p.id}
                  className="py-2.5 flex items-center justify-between gap-2 text-xs"
                >
                  <div className="truncate">
                    <div className="font-mono text-sm font-semibold text-foreground truncate">
                      {p.id}
                    </div>
                    <div className="text-xs text-muted-foreground truncate">{p.name}</div>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <span className="font-mono text-xs text-muted-foreground">
                      {calls} req/24h
                    </span>
                    <ProviderStatusBadge status={p.status} />
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      </div>

      {/* Recent Findings + Cases & Audit Activity */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <div className="lg:col-span-7 rounded-2xl border border-border bg-card p-5 space-y-3.5 shadow-sm">
          <div className="flex items-center justify-between">
            <h2 className="text-xs font-bold uppercase tracking-wider text-amber-900 dark:text-amber-300">
              Recent Intelligence Findings
            </h2>
            <Link
              href="/evidence"
              className="text-xs font-bold text-amber-800 dark:text-amber-300 hover:underline"
            >
              Evidence Library
            </Link>
          </div>
          {metrics.recentFindings.length === 0 ? (
            <p className="py-10 text-center text-sm text-muted-foreground">
              Zero findings recorded in workspace.
            </p>
          ) : (
            <div className="divide-y divide-border">
              {metrics.recentFindings.map((f) => (
                <div key={String(f.id)} className="py-3 flex items-start justify-between gap-3">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span className="rounded border border-amber-300 bg-amber-100 px-2 py-0.5 font-mono text-xs font-bold text-amber-950 dark:border-amber-500/40 dark:bg-amber-500/20 dark:text-amber-200">
                        {String(f.feature_code)}
                      </span>
                      <Link
                        href={`/investigations/${String(f.investigation_id)}`}
                        className="text-sm font-semibold text-foreground hover:text-amber-800 dark:hover:text-amber-300 truncate"
                      >
                        {String(f.title)}
                      </Link>
                    </div>
                    <div className="mt-1 text-xs font-mono text-muted-foreground">
                      Adapter: {String(f.provider_id)} • {formatDateTime(String(f.observed_at))}
                    </div>
                  </div>
                  <div className="flex items-center gap-1.5 shrink-0">
                    <SeverityBadge severity={String(f.severity)} />
                    <ConfidenceBadge level={String(f.confidence)} />
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="lg:col-span-5 space-y-5">
          <div className="rounded-2xl border border-border bg-card p-5 space-y-3.5 shadow-sm">
            <div className="flex items-center justify-between">
              <h2 className="text-xs font-bold uppercase tracking-wider text-amber-900 dark:text-amber-300">
                Saved Cases
              </h2>
              <Link
                href="/cases"
                className="text-xs font-bold text-amber-800 dark:text-amber-300 hover:underline"
              >
                Open Cases
              </Link>
            </div>
            {metrics.savedCases.length === 0 ? (
              <p className="py-4 text-sm text-muted-foreground">
                No investigation cases created yet.
              </p>
            ) : (
              <div className="space-y-2.5">
                {metrics.savedCases.map((c) => (
                  <Link
                    key={String(c.id)}
                    href={`/cases/${String(c.id)}`}
                    className="flex items-center justify-between rounded-xl border border-border bg-background px-3.5 py-2.5 text-sm hover:border-amber-400 hover:bg-amber-50/60 dark:hover:bg-amber-500/15 transition-colors"
                  >
                    <span className="flex items-center gap-2.5 font-semibold truncate">
                      <Briefcase className="h-4 w-4 text-amber-700 dark:text-amber-300 shrink-0" />
                      <span className="truncate">{String(c.title)}</span>
                    </span>
                    <ProviderStatusBadge status={String(c.status)} />
                  </Link>
                ))}
              </div>
            )}
          </div>

          <div className="rounded-2xl border border-border bg-card p-5 space-y-3 shadow-sm">
            <h2 className="text-xs font-bold uppercase tracking-wider text-amber-900 dark:text-amber-300">
              Recent Workspace Audit Trail
            </h2>
            {metrics.recentActivity.length === 0 ? (
              <p className="text-sm text-muted-foreground">No audit events recorded.</p>
            ) : (
              <div className="max-h-48 overflow-y-auto divide-y divide-border text-xs font-mono">
                {metrics.recentActivity.map((ev) => (
                  <div key={String(ev.id)} className="py-2 flex justify-between gap-2">
                    <span className="font-semibold text-amber-800 dark:text-amber-300 truncate">
                      {String(ev.action)}
                    </span>
                    <span className="text-muted-foreground shrink-0">
                      {formatDateTime(String(ev.created_at)).slice(11, 19)}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
