"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import { useForm } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import { z } from "zod";
import {
  Search,
  ShieldCheck,
  AlertTriangle,
  Download,
  GitFork,
  RefreshCw,
  Sparkles,
  ExternalLink,
  Zap,
} from "lucide-react";
import { ProviderStatusBadge } from "@/components/osint/Badges";
import { FindingsTable, type FindingRow } from "@/components/osint/FindingsTable";
import { formatDateTime } from "@/lib/utils";
import type { TargetType } from "@/lib/providers/types";

const formSchema = z.object({
  targetType: z.enum([
    "auto",
    "domain",
    "ip",
    "url",
    "email",
    "username",
    "phone",
    "hash",
    "organization",
  ]),
  targetValue: z.string().trim().min(1, "Enter a valid indicator to investigate").max(2048),
  scopePurpose: z
    .string()
    .trim()
    .min(5, "Document authorized scope & purpose (min 5 characters)")
    .max(500),
  authorizationConfirmed: z.boolean().refine((v) => v === true, {
    message: "You must attest that this lookup is within lawful / authorized scope.",
  }),
  externalDisclosureAccepted: z.boolean(),
});

type FormValues = z.infer<typeof formSchema>;

interface ProviderMeta {
  id: string;
  name: string;
  supportedTypes: string[];
  requiresApiKey: boolean;
  apiKeyEnvVars: string[];
  dataSentDisclosure: string;
  isExternalSubmission: boolean;
  status: "available" | "not_configured";
}

const QUICK_EXAMPLES: Record<string, Array<{ label: string; value: string }>> = {
  auto: [
    { label: "Domain: example.com", value: "example.com" },
    { label: "IP: 1.1.1.1", value: "1.1.1.1" },
    { label: "URL: https://example.com", value: "https://example.com" },
    { label: "Email: security@cloudflare.com", value: "security@cloudflare.com" },
    { label: "Phone: +14155552671", value: "+14155552671" },
  ],
  domain: [
    { label: "example.com", value: "example.com" },
    { label: "cloudflare.com", value: "cloudflare.com" },
    { label: "iana.org", value: "iana.org" },
  ],
  ip: [
    { label: "1.1.1.1", value: "1.1.1.1" },
    { label: "8.8.8.8", value: "8.8.8.8" },
  ],
  url: [
    { label: "https://example.com", value: "https://example.com" },
    { label: "https://www.cloudflare.com", value: "https://www.cloudflare.com" },
  ],
  email: [
    { label: "security@cloudflare.com", value: "security@cloudflare.com" },
    { label: "noc@iana.org", value: "noc@iana.org" },
  ],
  username: [
    { label: "torvalds", value: "torvalds" },
    { label: "octocat", value: "octocat" },
  ],
  phone: [
    { label: "+8801712345678", value: "+8801712345678" },
    { label: "+14155552671", value: "+14155552671" },
    { label: "+442079460958", value: "+442079460958" },
  ],
  hash: [
    {
      label: "SHA-256 Sample",
      value: "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
    },
  ],
  organization: [
    { label: "Cloudflare", value: "Cloudflare" },
    { label: "Mozilla", value: "Mozilla" },
  ],
};

export function InvestigationWorkbench({
  heading,
  description,
  lockedTargetType,
  initialQuery = "",
  placeholder = "example.com, 1.1.1.1, https://example.com, user@example.com, +14155552671, SHA-256...",
}: {
  heading: string;
  description: string;
  lockedTargetType?: Exclude<TargetType, "file">;
  initialQuery?: string;
  placeholder?: string;
}) {
  const [providers, setProviders] = useState<ProviderMeta[]>([]);
  const [running, setRunning] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [result, setResult] = useState<{
    investigation: Record<string, unknown>;
    providerExecutions: Array<Record<string, unknown>>;
    findings: FindingRow[];
    sources: Array<Record<string, unknown>>;
  } | null>(null);

  const [aiLoading, setAiLoading] = useState(false);
  const [aiResult, setAiResult] = useState<{
    disclaimer: string;
    summary: string;
    contradictionsOrGaps: string[];
    defensiveFollowUpQuestions: string[];
  } | null>(null);

  const {
    register,
    handleSubmit,
    watch,
    setValue,
    formState: { errors },
  } = useForm<FormValues>({
    resolver: zodResolver(formSchema),
    defaultValues: {
      targetType: lockedTargetType ?? "auto",
      targetValue: initialQuery,
      scopePurpose: "Authorized defensive cybersecurity & public-source infrastructure verification",
      authorizationConfirmed: true,
      externalDisclosureAccepted: true,
    },
  });

  useEffect(() => {
    if (initialQuery) {
      setValue("targetValue", initialQuery);
    }
  }, [initialQuery, setValue]);

  useEffect(() => {
    fetch("/api/providers")
      .then((r) => (r.ok ? r.json() : null))
      .then((d) => {
        if (d?.providers) setProviders(d.providers);
      })
      .catch(() => {});
  }, []);

  const selectedType = watch("targetType");
  const applicableProviders = providers.filter((p) =>
    selectedType === "auto" ? true : p.supportedTypes.includes(selectedType)
  );
  const quickChips = QUICK_EXAMPLES[selectedType] ?? QUICK_EXAMPLES.auto;

  async function onSubmit(values: FormValues) {
    setRunning(true);
    setErrorMsg(null);
    setAiResult(null);
    try {
      const res = await fetch("/api/investigations", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          targetType: values.targetType === "auto" ? undefined : values.targetType,
          targetValue: values.targetValue,
          scopePurpose: values.scopePurpose,
          authorizationConfirmed: values.authorizationConfirmed,
          externalDisclosureAccepted: values.externalDisclosureAccepted,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        setErrorMsg(data.error || "Investigation failed validation");
        return;
      }
      setResult(data);
    } catch (err) {
      setErrorMsg((err as Error).message);
    } finally {
      setRunning(false);
    }
  }

  async function handleExport(format: "pdf" | "json" | "csv" | "stix") {
    const invId = result?.investigation?.id;
    if (!invId) return;
    const res = await fetch("/api/reports", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ format, investigationId: invId }),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      setErrorMsg(err.error || "Export failed");
      return;
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `sentinel-${String(invId).slice(0, 8)}.${format === "stix" ? "stix.json" : format}`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  async function handleRerun() {
    const invId = result?.investigation?.id;
    if (!invId) return;
    setRunning(true);
    setErrorMsg(null);
    setAiResult(null);
    try {
      const res = await fetch(`/api/investigations/${invId}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "rerun" }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setErrorMsg(data.error || "Re-run failed");
        return;
      }
      setResult(data);
    } catch (err) {
      setErrorMsg((err as Error).message || "Network error during re-run");
    } finally {
      setRunning(false);
    }
  }

  async function handleOptInAi() {
    const invId = result?.investigation?.id;
    if (!invId) return;
    const ok = window.confirm(
      "CONSENT REQUIRED: Send sanitized public finding summaries from this investigation to the configured AI provider for non-evidentiary defensive review?"
    );
    if (!ok) return;
    setAiLoading(true);
    setErrorMsg(null);
    try {
      const res = await fetch("/api/ai/summarize", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ investigationId: invId, explicitAnalystConsent: true }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setErrorMsg(data.error || "AI summary unavailable");
        return;
      }
      setAiResult(data);
    } catch (err) {
      setErrorMsg((err as Error).message || "Network error requesting AI summary");
    } finally {
      setAiLoading(false);
    }
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-extrabold tracking-tight text-foreground">{heading}</h1>
        <p className="mt-1.5 text-sm leading-relaxed text-muted-foreground max-w-4xl">
          {description}
        </p>
      </div>

      {/* Investigation Launch Form */}
      <form
        onSubmit={handleSubmit(onSubmit)}
        className="rounded-2xl border border-border bg-card p-6 space-y-5 shadow-sm"
      >
        <div className="grid grid-cols-1 md:grid-cols-12 gap-4">
          {!lockedTargetType && (
            <div className="md:col-span-4">
              <label htmlFor="target-type" className="block text-sm font-semibold text-foreground mb-1.5">
                Target Classification
              </label>
              <select
                id="target-type"
                {...register("targetType")}
                className="w-full rounded-lg border border-input bg-background px-3.5 py-2.5 text-sm font-medium text-foreground focus:border-amber-500 focus:ring-2 focus:ring-amber-400/35 focus:outline-none"
              >
                <option value="auto">Auto-Detect Indicator</option>
                <option value="domain">Domain (DNS / RDAP / CT / TLS)</option>
                <option value="ip">Public IPv4 / IPv6 (ASN / RDAP)</option>
                <option value="url">Website URL (SSRF-Safe HTTP / Wayback)</option>
                <option value="email">Email Address (Syntax / SPF / DMARC / HIBP)</option>
                <option value="username">Username / Handle (Public APIs)</option>
                <option value="phone">Phone Number (ITU E.164 Metadata)</option>
                <option value="hash">File Hash (MD5 / SHA-1 / SHA-256)</option>
                <option value="organization">Organization / Legal Entity (GLEIF)</option>
              </select>
            </div>
          )}

          <div className={lockedTargetType ? "md:col-span-12" : "md:col-span-8"}>
            <label htmlFor="target-value" className="block text-sm font-semibold text-foreground mb-1.5">
              Target Indicator
            </label>
            <div className="relative">
              <Search className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-amber-700 dark:text-amber-400" />
              <input
                id="target-value"
                type="text"
                {...register("targetValue")}
                placeholder={placeholder}
                className="w-full rounded-lg border border-input bg-background pl-10 pr-4 py-2.5 text-sm font-mono text-foreground placeholder:text-muted-foreground focus:border-amber-500 focus:ring-2 focus:ring-amber-400/35 focus:outline-none"
              />
            </div>
            {errors.targetValue && (
              <p className="mt-1.5 text-xs font-medium text-red-700 dark:text-red-300">
                {errors.targetValue.message}
              </p>
            )}

            {/* Quick-Fill Example Chips for Effortless Usability */}
            <div className="mt-2.5 flex flex-wrap items-center gap-2">
              <span className="inline-flex items-center gap-1 text-xs font-semibold text-muted-foreground">
                <Zap className="h-3.5 w-3.5 text-amber-600 dark:text-amber-400" />
                Quick fill:
              </span>
              {quickChips.map((chip) => (
                <button
                  key={chip.value}
                  type="button"
                  onClick={() => setValue("targetValue", chip.value, { shouldValidate: true })}
                  className="rounded-full border border-amber-300 bg-amber-50 px-2.5 py-0.5 text-xs font-mono font-medium text-amber-950 hover:bg-amber-100 hover:border-amber-400 dark:border-amber-500/40 dark:bg-amber-500/15 dark:text-amber-200 dark:hover:bg-amber-500/25 transition-colors"
                >
                  {chip.label}
                </button>
              ))}
            </div>
          </div>
        </div>

        <div>
          <label htmlFor="scope-purpose" className="block text-sm font-semibold text-foreground mb-1.5">
            Investigation Scope & Lawful Purpose
          </label>
          <input
            id="scope-purpose"
            type="text"
            {...register("scopePurpose")}
            className="w-full rounded-lg border border-input bg-background px-3.5 py-2.5 text-sm text-foreground focus:border-amber-500 focus:ring-2 focus:ring-amber-400/35 focus:outline-none"
          />
          {errors.scopePurpose && (
            <p className="mt-1.5 text-xs font-medium text-red-700 dark:text-red-300">
              {errors.scopePurpose.message}
            </p>
          )}
        </div>

        {/* Provider Transparency & Consent Disclosure */}
        <div className="rounded-xl border border-amber-200 bg-amber-50/60 dark:border-border dark:bg-secondary/30 p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-xs font-bold uppercase tracking-wider text-amber-900 dark:text-amber-300">
              Provider Disclosure & Readiness ({applicableProviders.filter((p) => p.status === "available").length}{" "}
              ready / {applicableProviders.length} applicable)
            </span>
          </div>
          <div className="flex flex-wrap gap-1.5">
            {applicableProviders.map((p) => (
              <span
                key={p.id}
                title={p.dataSentDisclosure}
                className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 text-xs font-mono font-medium ${
                  p.status === "available"
                    ? "border-emerald-300 bg-emerald-100/80 text-emerald-900 dark:border-emerald-500/35 dark:bg-emerald-500/15 dark:text-emerald-300"
                    : "border-border bg-card text-muted-foreground"
                }`}
              >
                <span>{p.id}</span>
                <span className="text-[10px] uppercase opacity-80">
                  ({p.status === "available" ? "ready" : "key unset"})
                </span>
              </span>
            ))}
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-1.5 text-xs">
            <label className="flex items-start gap-2.5 cursor-pointer">
              <input
                type="checkbox"
                {...register("authorizationConfirmed")}
                className="mt-0.5 h-4 w-4 rounded border-input accent-amber-500"
              />
              <span className="text-xs leading-relaxed text-foreground/90">
                I confirm authorized scope and lawful public-source investigative purpose.
              </span>
            </label>
            <label className="flex items-start gap-2.5 cursor-pointer">
              <input
                type="checkbox"
                {...register("externalDisclosureAccepted")}
                className="mt-0.5 h-4 w-4 rounded border-input accent-amber-500"
              />
              <span className="text-xs leading-relaxed text-foreground/90">
                Consent to query configured external OSINT registries/APIs (uncheck for local-only
                validation).
              </span>
            </label>
          </div>
          {errors.authorizationConfirmed && (
            <p className="text-xs font-medium text-red-700 dark:text-red-300">
              {errors.authorizationConfirmed.message}
            </p>
          )}
        </div>

        <div className="flex items-center justify-end gap-3 pt-1">
          <button
            type="submit"
            disabled={running}
            className="inline-flex items-center gap-2 rounded-lg bg-gradient-to-r from-amber-400 via-amber-500 to-yellow-500 border border-amber-600/30 px-6 py-2.5 text-sm font-bold text-stone-950 shadow-sm hover:from-amber-500 hover:to-amber-400 disabled:opacity-50 transition-all"
          >
            <ShieldCheck className="h-4 w-4" />
            <span>{running ? "Executing Concurrent OSINT Adapters..." : "Run Investigation"}</span>
          </button>
        </div>
      </form>

      {errorMsg && (
        <div
          role="alert"
          className="flex items-start gap-3 rounded-xl border border-red-300 bg-red-50 p-4 text-sm text-red-900 dark:border-red-500/40 dark:bg-red-500/10 dark:text-red-200"
        >
          <AlertTriangle className="h-5 w-5 shrink-0 mt-0.5 text-red-600 dark:text-red-400" />
          <span>{errorMsg}</span>
        </div>
      )}

      {running && (
        <div className="rounded-2xl border border-border bg-card p-6 space-y-4 animate-pulse shadow-sm">
          <div className="h-5 w-64 rounded bg-secondary" />
          <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
            <div className="h-20 rounded-lg bg-secondary" />
            <div className="h-20 rounded-lg bg-secondary" />
            <div className="h-20 rounded-lg bg-secondary" />
            <div className="h-20 rounded-lg bg-secondary" />
          </div>
          <div className="h-36 rounded-lg bg-secondary" />
        </div>
      )}

      {/* Results View */}
      {result && !running && (
        <div className="space-y-6">
          {/* Header & Export Actions */}
          <div className="flex flex-wrap items-center justify-between gap-4 rounded-2xl border border-border bg-card p-5 shadow-sm">
            <div className="space-y-1">
              <div className="flex items-center gap-3">
                <span className="font-mono text-base font-extrabold text-amber-800 dark:text-amber-300">
                  {String(result.investigation.normalized_target)}
                </span>
                <ProviderStatusBadge status={String(result.investigation.status)} />
              </div>
              <div className="text-xs text-muted-foreground font-mono">
                ID: {String(result.investigation.id)} • Executed:{" "}
                {formatDateTime(String(result.investigation.created_at))}
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <Link
                href={`/graph?investigationId=${String(result.investigation.id)}`}
                className="inline-flex items-center gap-1.5 rounded-lg border border-amber-400 bg-amber-100 px-3.5 py-2 text-xs font-bold text-amber-950 hover:bg-amber-200 dark:border-amber-500/40 dark:bg-amber-500/20 dark:text-amber-200 dark:hover:bg-amber-500/30 transition-colors"
              >
                <GitFork className="h-4 w-4" />
                <span>Entity Graph</span>
              </Link>
              <button
                type="button"
                onClick={handleRerun}
                className="inline-flex items-center gap-1.5 rounded-lg border border-border bg-secondary px-3.5 py-2 text-xs font-semibold text-foreground hover:border-amber-400 transition-colors"
              >
                <RefreshCw className="h-4 w-4 text-amber-700 dark:text-amber-300" />
                <span>Re-run</span>
              </button>
              <button
                type="button"
                onClick={handleOptInAi}
                disabled={aiLoading}
                className="inline-flex items-center gap-1.5 rounded-lg border border-border bg-secondary px-3.5 py-2 text-xs font-semibold text-foreground hover:border-amber-400 transition-colors"
              >
                <Sparkles className="h-4 w-4 text-amber-600 dark:text-amber-300" />
                <span>{aiLoading ? "Analyzing..." : "Opt-In AI Review"}</span>
              </button>
              {(["pdf", "json", "csv", "stix"] as const).map((fmt) => (
                <button
                  key={fmt}
                  type="button"
                  onClick={() => handleExport(fmt)}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-border bg-background px-3 py-2 text-xs font-mono font-semibold uppercase text-foreground hover:border-amber-400 hover:bg-amber-50 dark:hover:bg-amber-500/15 transition-colors"
                >
                  <Download className="h-3.5 w-3.5 text-amber-700 dark:text-amber-300" />
                  <span>{fmt}</span>
                </button>
              ))}
            </div>
          </div>

          {aiResult && (
            <div className="rounded-2xl border border-amber-400 bg-amber-50 p-5 space-y-2 dark:border-amber-500/40 dark:bg-amber-500/10">
              <div className="text-xs font-mono font-bold uppercase text-amber-900 dark:text-amber-300">
                {aiResult.disclaimer}
              </div>
              <p className="text-sm text-foreground leading-relaxed">{aiResult.summary}</p>
            </div>
          )}

          {/* Individual Provider Execution Telemetry */}
          <div className="rounded-2xl border border-border bg-card p-5 space-y-3.5 shadow-sm">
            <h2 className="text-xs font-bold uppercase tracking-wider text-amber-900 dark:text-amber-300">
              Provider Adapter Telemetry & Coverage
            </h2>
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
              {result.providerExecutions.map((pe) => (
                <div
                  key={String(pe.id)}
                  className="rounded-xl border border-border bg-background p-3.5 text-xs space-y-1.5"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-sm font-bold text-foreground truncate">
                      {String(pe.provider_id)}
                    </span>
                    <ProviderStatusBadge status={String(pe.status)} />
                  </div>
                  <div className="text-xs text-muted-foreground flex justify-between font-mono">
                    <span>Findings: {Number(pe.findings_count ?? 0)}</span>
                    <span>{pe.duration_ms !== null ? `${pe.duration_ms}ms` : ""}</span>
                  </div>
                  {Boolean(pe.error_message) && (
                    <div className="text-xs text-amber-800 dark:text-amber-300 break-words">
                      {String(pe.error_message)}
                    </div>
                  )}
                </div>
              ))}
            </div>
          </div>

          {/* Normalized Findings Table */}
          <div className="space-y-2.5">
            <h2 className="text-xs font-bold uppercase tracking-wider text-amber-900 dark:text-amber-300">
              Normalized Intelligence Findings
            </h2>
            <FindingsTable findings={result.findings} />
          </div>

          {/* Source Citations */}
          {result.sources.length > 0 && (
            <div className="rounded-2xl border border-border bg-card p-5 space-y-3 shadow-sm">
              <h2 className="text-xs font-bold uppercase tracking-wider text-amber-900 dark:text-amber-300">
                Verifiable Provenance & Source Citations ({result.sources.length})
              </h2>
              <div className="divide-y divide-border text-sm">
                {result.sources.map((src) => (
                  <div
                    key={String(src.id)}
                    className="py-2.5 flex flex-wrap items-center justify-between gap-2"
                  >
                    <div>
                      <span className="font-mono font-bold text-amber-800 dark:text-amber-300 mr-2">
                        [{String(src.provider_id)}]
                      </span>
                      <span className="font-medium text-foreground">
                        {String(src.citation_label || src.source_name)}
                      </span>
                      {Boolean(src.content_hash) && (
                        <span className="ml-2 font-mono text-xs text-muted-foreground">
                          SHA-256: {String(src.content_hash).slice(0, 16)}…
                        </span>
                      )}
                    </div>
                    {Boolean(src.source_url) && (
                      <a
                        href={String(src.source_url)}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="inline-flex items-center gap-1 text-xs font-mono font-semibold text-amber-800 dark:text-amber-300 hover:underline"
                      >
                        <span>Source</span>
                        <ExternalLink className="h-3.5 w-3.5" />
                      </a>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
