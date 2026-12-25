"use client";

import React, { useCallback, useEffect, useState } from "react";
import { Copy, Download, KeyRound, Shield, ShieldOff } from "lucide-react";

type MfaAction = "enroll" | "codes" | "disable";

const ACTIONS: Record<MfaAction, { method: string; url: string; submit: string; note?: string }> = {
  enroll: {
    method: "POST",
    url: "/api/auth/mfa",
    submit: "Continue",
    note: "Your current authenticator and recovery codes keep working until you verify the new one.",
  },
  codes: {
    method: "POST",
    url: "/api/auth/mfa/recovery-codes",
    submit: "Generate New Codes",
    note: "All of your existing recovery codes will stop working.",
  },
  disable: {
    method: "DELETE",
    url: "/api/auth/mfa",
    submit: "Turn Off MFA",
    note: "Your account will be protected by your password only, and your recovery codes will be deleted.",
  },
};

const inputClass =
  "w-full rounded-lg border border-input bg-background px-3.5 py-2 focus:border-amber-500 focus:outline-none";
const primaryClass =
  "rounded-lg bg-gradient-to-r from-amber-400 to-yellow-500 px-4 py-2 text-xs font-bold text-stone-950 disabled:opacity-50";
const secondaryClass =
  "inline-flex items-center gap-2 rounded-lg border border-border px-4 py-2 text-xs font-bold hover:bg-secondary";
const dangerClass =
  "inline-flex items-center gap-2 rounded-lg border border-red-300 px-4 py-2 text-xs font-bold text-red-700 hover:bg-red-50 disabled:opacity-50 dark:border-red-500/40 dark:text-red-300 dark:hover:bg-red-500/10";

export function MfaSettings({
  onStatus,
  onError,
  onChanged,
}: {
  onStatus: (message: string | null) => void;
  onError: (message: string | null) => void;
  onChanged: () => void;
}) {
  const [status, setStatus] = useState<{ enabled: boolean; recoveryCodesRemaining: number } | null>(null);
  const [action, setAction] = useState<MfaAction | null>(null);
  const [password, setPassword] = useState("");
  const [currentCode, setCurrentCode] = useState("");
  const [secret, setSecret] = useState<string | null>(null);
  const [verifyCode, setVerifyCode] = useState("");
  const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null);
  const [busy, setBusy] = useState(false);

  const loadStatus = useCallback(async () => {
    const res = await fetch("/api/auth/mfa").catch(() => null);
    if (res?.ok) setStatus(await res.json());
  }, []);

  useEffect(() => {
    loadStatus();
  }, [loadStatus]);

  function closeForm() {
    setAction(null);
    setPassword("");
    setCurrentCode("");
  }

  async function send(method: string, url: string, body: unknown): Promise<Record<string, unknown> | null> {
    onError(null);
    onStatus(null);
    setBusy(true);
    try {
      const res = await fetch(url, {
        method,
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        onError(data.error || "The MFA change failed. Please try again.");
        return null;
      }
      return data;
    } catch {
      onError("Network error. Please try again.");
      return null;
    } finally {
      setBusy(false);
    }
  }

  async function submitAction(e: React.FormEvent) {
    e.preventDefault();
    if (!action) return;
    const { method, url } = ACTIONS[action];
    const data = await send(method, url, {
      password,
      currentCode: status?.enabled ? currentCode : undefined,
    });
    if (!data) return;
    closeForm();
    if (action === "enroll") {
      setSecret(String(data.secret));
      return;
    }
    if (action === "codes") setRecoveryCodes(data.recoveryCodes as string[]);
    onStatus(action === "codes" ? "New recovery codes generated." : "Multi-factor authentication is off.");
    await loadStatus();
    onChanged();
  }

  async function submitVerification(e: React.FormEvent) {
    e.preventDefault();
    const data = await send("PUT", "/api/auth/mfa", { code: verifyCode });
    if (!data) return;
    setSecret(null);
    setVerifyCode("");
    setRecoveryCodes(data.recoveryCodes as string[]);
    onStatus("Multi-factor authentication is on. Save your recovery codes now.");
    await loadStatus();
    onChanged();
  }

  async function copyCodes() {
    try {
      await navigator.clipboard.writeText(recoveryCodes!.join("\n"));
      onStatus("Recovery codes copied.");
    } catch {
      onError("Could not copy the codes. Select them and copy manually, or download them.");
    }
  }

  function downloadCodes() {
    const text = `Sentinel OSINT recovery codes\nEach code works once.\n\n${recoveryCodes!.join("\n")}\n`;
    const url = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = "sentinel-osint-recovery-codes.txt";
    a.click();
    URL.revokeObjectURL(url);
  }

  const idle = status !== null && !action && !secret && !recoveryCodes;
  const remaining = status?.recoveryCodesRemaining ?? 0;

  return (
    <div className="rounded-2xl border border-border bg-card p-6 space-y-4 text-sm shadow-sm">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-xs font-bold uppercase tracking-wider text-amber-900 dark:text-amber-300">
            Multi-Factor Authentication (RFC 6238 TOTP)
          </h2>
          <p className="text-muted-foreground mt-1">
            Status:{" "}
            <span className="font-semibold text-foreground">
              {status === null ? "Loading…" : status.enabled ? "ENABLED" : "Not Enrolled"}
            </span>
            {status?.enabled && ` · ${remaining} recovery code${remaining === 1 ? "" : "s"} left`}
          </p>
          {idle && status.enabled && remaining <= 3 && (
            <p className="mt-1 font-semibold text-amber-800 dark:text-amber-300">
              {remaining === 0 ? "You have no recovery codes." : "You are running low on recovery codes."}{" "}
              Generate new ones so you can still sign in if you lose your authenticator.
            </p>
          )}
        </div>
        {idle && (
          <div className="flex flex-wrap gap-2.5">
            <button
              type="button"
              onClick={() => setAction("enroll")}
              className="inline-flex items-center gap-2 rounded-lg border border-amber-400 bg-amber-100 px-4 py-2 text-xs font-bold text-amber-950 hover:bg-amber-200 dark:border-amber-500/40 dark:bg-amber-500/20 dark:text-amber-200"
            >
              <Shield className="h-4 w-4" />
              <span>{status.enabled ? "Replace Authenticator" : "Enroll Authenticator"}</span>
            </button>
            {status.enabled && (
              <>
                <button type="button" onClick={() => setAction("codes")} className={secondaryClass}>
                  <KeyRound className="h-4 w-4" />
                  <span>New Recovery Codes</span>
                </button>
                <button type="button" onClick={() => setAction("disable")} className={dangerClass}>
                  <ShieldOff className="h-4 w-4" />
                  <span>Turn Off</span>
                </button>
              </>
            )}
          </div>
        )}
      </div>

      {action && (
        <form onSubmit={submitAction} className="space-y-3 border-t border-border pt-4 max-w-sm">
          {status?.enabled && ACTIONS[action].note && (
            <p className="text-xs text-muted-foreground">{ACTIONS[action].note}</p>
          )}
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
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className={inputClass}
            />
          </div>
          {status?.enabled && (
            <div>
              <label htmlFor="mfa-current-code" className="block text-xs font-semibold mb-1.5">
                Authenticator or recovery code
              </label>
              <input
                id="mfa-current-code"
                type="text"
                autoComplete="one-time-code"
                required
                maxLength={40}
                value={currentCode}
                onChange={(e) => setCurrentCode(e.target.value)}
                className={`${inputClass} font-mono`}
              />
            </div>
          )}
          <div className="flex gap-2.5">
            <button
              type="submit"
              disabled={busy}
              className={action === "disable" ? dangerClass : primaryClass}
            >
              {ACTIONS[action].submit}
            </button>
            <button type="button" onClick={closeForm} className={secondaryClass}>
              Cancel
            </button>
          </div>
        </form>
      )}

      {secret && (
        <form onSubmit={submitVerification} className="space-y-3 border-t border-border pt-4">
          <div className="text-xs">
            Add Base32 Secret to Authenticator App:{" "}
            <code className="break-all rounded-md border border-amber-300 bg-amber-50 px-2.5 py-1 font-mono font-bold text-amber-950 dark:border-amber-500/40 dark:bg-amber-500/15 dark:text-amber-200">
              {secret}
            </code>
          </div>
          <div className="flex gap-2.5 max-w-xs">
            <input
              type="text"
              inputMode="numeric"
              aria-label="6-digit code from the new authenticator"
              maxLength={6}
              required
              value={verifyCode}
              onChange={(e) => setVerifyCode(e.target.value)}
              placeholder="6-digit code"
              className={`${inputClass} font-mono`}
            />
            <button type="submit" disabled={busy} className={primaryClass}>
              Verify
            </button>
          </div>
        </form>
      )}

      {recoveryCodes && (
        <div className="space-y-3 border-t border-border pt-4">
          <p className="font-semibold">Save these recovery codes. They will not be shown again.</p>
          <p className="text-xs text-muted-foreground">
            If you lose your authenticator, use one in place of the 6-digit code. Each code works once.
          </p>
          <ul className="grid max-w-md grid-cols-1 gap-2 rounded-lg border border-amber-300 bg-amber-50 p-3 font-mono text-xs font-bold text-amber-950 sm:grid-cols-2 dark:border-amber-500/40 dark:bg-amber-500/15 dark:text-amber-200">
            {recoveryCodes.map((code) => (
              <li key={code}>{code}</li>
            ))}
          </ul>
          <div className="flex flex-wrap gap-2.5">
            <button type="button" onClick={copyCodes} className={secondaryClass}>
              <Copy className="h-4 w-4" />
              <span>Copy</span>
            </button>
            <button type="button" onClick={downloadCodes} className={secondaryClass}>
              <Download className="h-4 w-4" />
              <span>Download</span>
            </button>
            <button type="button" onClick={() => setRecoveryCodes(null)} className={primaryClass}>
              I&apos;ve Saved Them
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
