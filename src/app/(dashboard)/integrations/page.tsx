"use client";

import React, { useEffect, useState } from "react";
import { ProviderStatusBadge } from "@/components/osint/Badges";

interface ProviderItem {
  id: string;
  name: string;
  category: string;
  supportedTypes: string[];
  requiresApiKey: boolean;
  apiKeyEnvVars: string[];
  freeTierAvailable: boolean;
  commercialNote: string;
  dataSentDisclosure: string;
  status: "available" | "not_configured";
}

export default function IntegrationsPage() {
  const [providers, setProviders] = useState<ProviderItem[]>([]);
  const [telemetry, setTelemetry] = useState<
    Array<{ providerId: string; status: string; count24h: number }>
  >([]);
  const [runtime, setRuntime] = useState<Record<string, unknown> | null>(null);

  useEffect(() => {
    fetch("/api/providers")
      .then((r) => (r.ok ? r.json() : null))
      .then((d) => {
        if (d) {
          setProviders(d.providers ?? []);
          setTelemetry(d.telemetry24h ?? []);
          setRuntime(d.runtime ?? null);
        }
      });
  }, []);

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-extrabold tracking-tight text-foreground">
          OSINT Provider Integrations & Readiness Matrix
        </h1>
        <p className="mt-1.5 text-sm leading-relaxed text-muted-foreground max-w-4xl">
          Transparent live configuration status, server environment variables, data-transmission
          disclosures, and verified free/commercial terms. Secret API keys remain exclusively on the
          server and are never stored in browser-readable database records.
        </p>
      </div>

      {runtime && (
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 text-xs font-mono">
          <div className="rounded-xl border border-border bg-card p-4 shadow-sm">
            <span className="text-muted-foreground">Database Engine: </span>
            <span className="text-amber-800 dark:text-amber-300 font-bold">
              {String(runtime.databaseBackend)}
            </span>
          </div>
          <div className="rounded-xl border border-border bg-card p-4 shadow-sm">
            <span className="text-muted-foreground">Job Queue Mode: </span>
            <span className="text-amber-800 dark:text-amber-300 font-bold">
              {String(runtime.workerMode)}
            </span>
          </div>
          <div className="rounded-xl border border-border bg-card p-4 shadow-sm">
            <span className="text-muted-foreground">Opt-In AI Layer: </span>
            <span className="text-amber-800 dark:text-amber-300 font-bold">
              {runtime.aiAvailable ? "Configured (Consent Gated)" : "Not Configured (Disabled)"}
            </span>
          </div>
        </div>
      )}

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {providers.map((p) => {
          const calls = telemetry
            .filter((t) => t.providerId === p.id)
            .reduce((acc, t) => acc + t.count24h, 0);

          return (
            <div
              key={p.id}
              className="rounded-2xl border border-border bg-card p-5 space-y-3 text-sm shadow-sm"
            >
              <div className="flex items-start justify-between gap-2">
                <div>
                  <div className="font-mono font-extrabold text-base text-foreground">{p.id}</div>
                  <div className="text-xs text-muted-foreground">{p.name}</div>
                </div>
                <ProviderStatusBadge status={p.status} />
              </div>

              <div className="flex flex-wrap gap-1.5">
                {p.supportedTypes.map((t) => (
                  <span
                    key={t}
                    className="rounded-md border border-amber-300 bg-amber-50 px-2 py-0.5 font-mono text-xs font-semibold uppercase text-amber-950 dark:border-amber-500/35 dark:bg-amber-500/15 dark:text-amber-200"
                  >
                    {t}
                  </span>
                ))}
              </div>

              <p className="text-xs leading-relaxed text-muted-foreground">
                <strong className="text-foreground">Data Sent:</strong> {p.dataSentDisclosure}
              </p>
              <p className="text-xs leading-relaxed text-muted-foreground">
                <strong className="text-foreground">Terms & Quotas:</strong> {p.commercialNote}
              </p>

              <div className="flex items-center justify-between border-t border-border pt-2.5 font-mono text-xs">
                <span className="text-muted-foreground">
                  {p.requiresApiKey
                    ? `Env: ${p.apiKeyEnvVars.join(" / ")}`
                    : "Zero API Key Required"}
                </span>
                <span className="font-bold text-amber-800 dark:text-amber-300">
                  {calls} execs (24h)
                </span>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
