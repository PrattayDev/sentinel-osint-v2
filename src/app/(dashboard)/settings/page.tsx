"use client";

import React, { useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import { Shield, Trash2, CheckCircle2, AlertTriangle } from "lucide-react";
import { formatDateTime } from "@/lib/utils";

export default function SettingsGovernancePage() {
  const router = useRouter();
  const [fullName, setFullName] = useState("");
  const [invRetention, setInvRetention] = useState(90);
  const [auditRetention, setAuditRetention] = useState(365);
  const [autoRedactGeo, setAutoRedactGeo] = useState(true);
  const [autoHardDelete, setAutoHardDelete] = useState(true);
  const [mfaEnabled, setMfaEnabled] = useState(false);
  const [mfaSecret, setMfaSecret] = useState<string | null>(null);
  const [mfaCode, setMfaCode] = useState("");
  const [mfaFormOpen, setMfaFormOpen] = useState(false);
  const [mfaPassword, setMfaPassword] = useState("");
  const [mfaCurrentCode, setMfaCurrentCode] = useState("");
  const [auditEvents, setAuditEvents] = useState<Array<Record<string, unknown>>>([]);
  const [statusBanner, setStatusBanner] = useState<string | null>(null);
  const [errorBanner, setErrorBanner] = useState<string | null>(null);

  async function loadSettings() {
    const res = await fetch("/api/settings");
    if (!res.ok) return;
    const d = await res.json();
    setFullName(d.user?.fullName ?? "");
    setMfaEnabled(Boolean(d.user?.mfaEnabled));
    if (d.retentionPolicy) {
      setInvRetention(Number(d.retentionPolicy.investigation_retention_days ?? 90));
      setAuditRetention(Number(d.retentionPolicy.audit_retention_days ?? 365));
      setAutoRedactGeo(Boolean(d.retentionPolicy.auto_redact_geolocation));
      setAutoHardDelete(Boolean(d.retentionPolicy.auto_hard_delete_expired));
    }
    setAuditEvents(d.auditEvents ?? []);
  }

  useEffect(() => {
    loadSettings();
  }, []);

  async function saveRetentionAndProfile(e: React.FormEvent) {
    e.preventDefault();
    setErrorBanner(null);
    setStatusBanner(null);
    const res = await fetch("/api/settings", {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        fullName,
        investigationRetentionDays: Number(invRetention),
        auditRetentionDays: Number(auditRetention),
        autoRedactGeolocation: autoRedactGeo,
        autoHardDeleteExpired: autoHardDelete,
      }),
    });
    if (res.ok) {
      setStatusBanner("Profile & data-retention policy saved.");
      loadSettings();
      router.refresh();
    } else {
      const d = await res.json().catch(() => ({}));
      setErrorBanner(d.error || "Failed to save profile & retention policy.");
    }
  }

  async function triggerPurgeNow() {
    if (!window.confirm("Hard-delete expired investigations older than your retention window now?"))
      return;
    setErrorBanner(null);
    setStatusBanner(null);
    const res = await fetch("/api/settings", {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ triggerRetentionPurgeNow: true }),
    });
    if (res.ok) {
      const d = await res.json();
      setStatusBanner(`Retention sweep completed (${d.purgedCount} expired record(s) purged).`);
      loadSettings();
    } else {
      const d = await res.json().catch(() => ({}));
      setErrorBanner(d.error || "Retention purge failed.");
    }
  }

  function closeMfaForm() {
    setMfaFormOpen(false);
    setMfaPassword("");
    setMfaCurrentCode("");
  }

  async function initiateMfa(e: React.FormEvent) {
    e.preventDefault();
    setErrorBanner(null);
    setStatusBanner(null);
    const res = await fetch("/api/auth/mfa", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        password: mfaPassword,
        currentCode: mfaEnabled ? mfaCurrentCode : undefined,
      }),
    });
    if (res.ok) {
      const d = await res.json();
      setMfaSecret(d.secret);
      closeMfaForm();
    } else {
      const d = await res.json().catch(() => ({}));
      setErrorBanner(d.error || "Unable to initiate MFA enrollment.");
    }
  }

  async function confirmMfa(e: React.FormEvent) {
    e.preventDefault();
    setErrorBanner(null);
    setStatusBanner(null);
    const res = await fetch("/api/auth/mfa", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ code: mfaCode }),
    });
    if (res.ok) {
      setMfaSecret(null);
      setMfaCode("");
      setStatusBanner("TOTP Multi-Factor Authentication enabled.");
      loadSettings();
    } else {
      const d = await res.json().catch(() => ({}));
      setErrorBanner(d.error || "Invalid 6-digit verification code. Please try again.");
    }
  }

  async function handleHardAccountDelete() {
    const confirmText = window.prompt(
      'IRREVERSIBLE ACTION: Type "DELETE MY ACCOUNT" to permanently hard-delete your profile, personal workspace, cases, and investigations:'
    );
    if (confirmText !== "DELETE MY ACCOUNT") return;
    setErrorBanner(null);
    const res = await fetch("/api/auth/me", { method: "DELETE" });
    if (res.ok) {
      router.push("/login");
    } else {
      const d = await res.json().catch(() => ({}));
      setErrorBanner(d.error || "Account deletion failed.");
    }
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-extrabold tracking-tight text-foreground">
          Security, Retention & Account Governance
        </h1>
        <p className="mt-1 text-sm text-muted-foreground">
          Manage investigator profile, TOTP MFA, automated hard-deletion retention rules, audit
          trail inspection, and irreversible account deletion.
        </p>
      </div>

      {statusBanner && (
        <div className="flex items-center gap-2.5 rounded-xl border border-emerald-300 bg-emerald-50 p-3.5 text-sm font-medium text-emerald-900 dark:border-emerald-500/40 dark:bg-emerald-500/10 dark:text-emerald-200">
          <CheckCircle2 className="h-4 w-4 text-emerald-700 dark:text-emerald-300" />
          <span>{statusBanner}</span>
        </div>
      )}

      {errorBanner && (
        <div
          role="alert"
          className="flex items-center gap-2.5 rounded-xl border border-red-300 bg-red-50 p-3.5 text-sm font-medium text-red-900 dark:border-red-500/40 dark:bg-red-500/10 dark:text-red-200"
        >
          <AlertTriangle className="h-4 w-4 text-red-600 dark:text-red-400" />
          <span>{errorBanner}</span>
        </div>
      )}

      <form
        onSubmit={saveRetentionAndProfile}
        className="rounded-2xl border border-border bg-card p-6 space-y-5 text-sm shadow-sm"
      >
        <h2 className="text-xs font-bold uppercase tracking-wider text-amber-900 dark:text-amber-300">
          Profile & Workspace Retention Policy
        </h2>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <div>
            <label className="block font-semibold mb-1.5">Display Name</label>
            <input
              type="text"
              value={fullName}
              onChange={(e) => setFullName(e.target.value)}
              className="w-full rounded-lg border border-input bg-background px-3.5 py-2.5 focus:border-amber-500 focus:outline-none"
            />
          </div>
          <div>
            <label className="block font-semibold mb-1.5">Investigation Retention (Days)</label>
            <input
              type="number"
              min={1}
              max={3650}
              value={invRetention}
              onChange={(e) => setInvRetention(Number(e.target.value))}
              className="w-full rounded-lg border border-input bg-background px-3.5 py-2.5 font-mono focus:border-amber-500 focus:outline-none"
            />
          </div>
          <div>
            <label className="block font-semibold mb-1.5">Security Audit Retention (Days)</label>
            <input
              type="number"
              min={7}
              max={3650}
              value={auditRetention}
              onChange={(e) => setAuditRetention(Number(e.target.value))}
              className="w-full rounded-lg border border-input bg-background px-3.5 py-2.5 font-mono focus:border-amber-500 focus:outline-none"
            />
          </div>
        </div>

        <div className="flex flex-wrap gap-6">
          <label className="flex items-center gap-2.5 cursor-pointer">
            <input
              type="checkbox"
              checked={autoRedactGeo}
              onChange={(e) => setAutoRedactGeo(e.target.checked)}
              className="h-4 w-4 rounded border-input accent-amber-500"
            />
            <span>Redact EXIF GPS coordinates by default</span>
          </label>
          <label className="flex items-center gap-2.5 cursor-pointer">
            <input
              type="checkbox"
              checked={autoHardDelete}
              onChange={(e) => setAutoHardDelete(e.target.checked)}
              className="h-4 w-4 rounded border-input accent-amber-500"
            />
            <span>Automatically hard-delete expired investigations</span>
          </label>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <button
            type="submit"
            className="rounded-lg bg-gradient-to-r from-amber-400 via-amber-500 to-yellow-500 border border-amber-600/30 px-5 py-2.5 text-sm font-bold text-stone-950 shadow-sm hover:from-amber-500 hover:to-amber-400"
          >
            Save Policy
          </button>
          <button
            type="button"
            onClick={triggerPurgeNow}
            className="rounded-lg border border-border bg-secondary px-4 py-2.5 text-sm font-semibold hover:border-amber-400"
          >
            Run Retention Purge Now
          </button>
        </div>
      </form>

      {/* Optional TOTP MFA */}
      <div className="rounded-2xl border border-border bg-card p-6 space-y-4 text-sm shadow-sm">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-xs font-bold uppercase tracking-wider text-amber-900 dark:text-amber-300">
              Multi-Factor Authentication (RFC 6238 TOTP)
            </h2>
            <p className="text-muted-foreground mt-1">
              Status: <span className="font-semibold text-foreground">{mfaEnabled ? "ENABLED" : "Not Enrolled"}</span>
            </p>
          </div>
          {!mfaFormOpen && !mfaSecret && (
            <button
              type="button"
              onClick={() => setMfaFormOpen(true)}
              className="inline-flex items-center gap-2 rounded-lg border border-amber-400 bg-amber-100 px-4 py-2 text-xs font-bold text-amber-950 hover:bg-amber-200 dark:border-amber-500/40 dark:bg-amber-500/20 dark:text-amber-200"
            >
              <Shield className="h-4 w-4" />
              <span>{mfaEnabled ? "Replace Authenticator" : "Enroll Authenticator"}</span>
            </button>
          )}
        </div>

        {mfaFormOpen && !mfaSecret && (
          <form onSubmit={initiateMfa} className="space-y-3 border-t border-border pt-4 max-w-xs">
            <div>
              <label htmlFor="mfa-password" className="block text-xs font-semibold mb-1.5">
                Confirm your password
              </label>
              <input
                id="mfa-password"
                type="password"
                autoComplete="current-password"
                required
                maxLength={128}
                value={mfaPassword}
                onChange={(e) => setMfaPassword(e.target.value)}
                className="w-full rounded-lg border border-input bg-background px-3.5 py-2 focus:border-amber-500 focus:outline-none"
              />
            </div>
            {mfaEnabled && (
              <div>
                <label htmlFor="mfa-current-code" className="block text-xs font-semibold mb-1.5">
                  Code from your current authenticator
                </label>
                <input
                  id="mfa-current-code"
                  type="text"
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  required
                  maxLength={6}
                  value={mfaCurrentCode}
                  onChange={(e) => setMfaCurrentCode(e.target.value)}
                  className="w-full rounded-lg border border-input bg-background px-3.5 py-2 focus:border-amber-500 focus:outline-none font-mono"
                />
                <p className="mt-1.5 text-xs text-muted-foreground">
                  Your current authenticator keeps working until you verify the new one.
                </p>
              </div>
            )}
            <div className="flex gap-2.5">
              <button
                type="submit"
                className="rounded-lg bg-gradient-to-r from-amber-400 to-yellow-500 px-4 py-2 text-xs font-bold text-stone-950"
              >
                Continue
              </button>
              <button
                type="button"
                onClick={closeMfaForm}
                className="rounded-lg border border-border px-4 py-2 text-xs font-bold hover:bg-secondary"
              >
                Cancel
              </button>
            </div>
          </form>
        )}

        {mfaSecret && (
          <form onSubmit={confirmMfa} className="space-y-3 border-t border-border pt-4">
            <div className="text-xs">
              Add Base32 Secret to Authenticator App:{" "}
              <code className="rounded-md border border-amber-300 bg-amber-50 px-2.5 py-1 font-mono font-bold text-amber-950 dark:border-amber-500/40 dark:bg-amber-500/15 dark:text-amber-200">
                {mfaSecret}
              </code>
            </div>
            <div className="flex gap-2.5 max-w-xs">
              <input
                type="text"
                maxLength={6}
                required
                value={mfaCode}
                onChange={(e) => setMfaCode(e.target.value)}
                placeholder="6-digit code"
                className="flex-1 rounded-lg border border-input bg-background px-3.5 py-2 font-mono focus:border-amber-500 focus:outline-none"
              />
              <button
                type="submit"
                className="rounded-lg bg-gradient-to-r from-amber-400 to-yellow-500 px-4 py-2 text-xs font-bold text-stone-950"
              >
                Verify
              </button>
            </div>
          </form>
        )}
      </div>

      {/* Audit Log */}
      <div className="rounded-2xl border border-border bg-card p-6 space-y-3.5 text-sm shadow-sm">
        <h2 className="text-xs font-bold uppercase tracking-wider text-amber-900 dark:text-amber-300">
          Security & Privacy Audit Trail ({auditEvents.length})
        </h2>
        <div className="max-h-64 overflow-y-auto divide-y divide-border font-mono text-xs">
          {auditEvents.map((ev) => (
            <div key={String(ev.id)} className="py-2 flex justify-between gap-2">
              <span className="font-semibold text-amber-800 dark:text-amber-300">
                {String(ev.action)} ({String(ev.resource_type)})
              </span>
              <span className="text-muted-foreground">{formatDateTime(String(ev.created_at))}</span>
            </div>
          ))}
        </div>
      </div>

      {/* Danger Zone: Hard Account Deletion */}
      <div className="rounded-2xl border border-red-300 bg-red-50/70 dark:border-red-500/35 dark:bg-red-500/5 p-6 flex flex-wrap items-center justify-between gap-4 text-sm shadow-sm">
        <div>
          <div className="font-bold text-red-900 dark:text-red-300">
            Irreversible Account & Workspace Hard Deletion
          </div>
          <p className="mt-0.5 text-xs text-red-800/80 dark:text-muted-foreground">
            Permanently deletes your profile, credentials, personal workspace, cases, investigations,
            and findings via PostgreSQL ON DELETE CASCADE.
          </p>
        </div>
        <button
          type="button"
          onClick={handleHardAccountDelete}
          className="inline-flex items-center gap-2 rounded-lg border border-red-400 bg-red-100 px-4 py-2.5 text-xs font-bold text-red-900 hover:bg-red-200 dark:border-red-500/50 dark:bg-red-500/20 dark:text-red-200 dark:hover:bg-red-500/30"
        >
          <Trash2 className="h-4 w-4" />
          <span>Delete Account</span>
        </button>
      </div>
    </div>
  );
}
