"use client";

import React, { useEffect, useState } from "react";
import { Shield, Lock, KeyRound, Eye, EyeOff, Wand2, AlertTriangle, CheckCircle2 } from "lucide-react";

export default function AuthPortalPage() {
  const [tab, setTab] = useState<"login" | "register" | "reset">("login");

  // Login state
  const [loginEmail, setLoginEmail] = useState("");
  const [loginPassword, setLoginPassword] = useState("");
  const [loginTotp, setLoginTotp] = useState("");
  const [needsMfa, setNeedsMfa] = useState(false);

  // Register state
  const [fullName, setFullName] = useState("");
  const [regEmail, setRegEmail] = useState("");
  const [regPassword, setRegPassword] = useState("");
  const [showRegPwd, setShowRegPwd] = useState(false);
  const [acceptEthicalUse, setAcceptEthicalUse] = useState(false);

  // Reset state
  const [resetEmail, setResetEmail] = useState("");
  const [resetToken, setResetToken] = useState("");
  const [newResetPassword, setNewResetPassword] = useState("");

  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [infoMsg, setInfoMsg] = useState<string | null>(null);

  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const urlTab = params.get("tab");
    const urlToken = params.get("token");
    if (urlTab === "reset" || urlToken) {
      setTab("reset");
    }
    if (urlToken) {
      setResetToken(urlToken);
      setInfoMsg("Reset token loaded from email link. Enter your new password below.");
      // Strip the one-time token from the URL bar so it does not linger in browser history
      window.history.replaceState(null, "", "/login");
    }
  }, []);

  function generateStrongPassword() {
    const chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*";
    const arr = new Uint32Array(18);
    crypto.getRandomValues(arr);
    let pwd = "Sn9!";
    for (let i = 0; i < arr.length; i++) {
      pwd += chars[arr[i] % chars.length];
    }
    setRegPassword(pwd);
    setShowRegPwd(true);
  }

  async function handleLogin(e: React.FormEvent) {
    e.preventDefault();
    setErrorMsg(null);
    setInfoMsg(null);
    setLoading(true);
    try {
      const res = await fetch("/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          email: loginEmail,
          password: loginPassword,
          totpCode: loginTotp || undefined,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        if (data.code === "MFA_REQUIRED") {
          setNeedsMfa(true);
        }
        setErrorMsg(data.error || "Authentication failed");
        return;
      }
      window.location.assign("/");
    } catch (err) {
      setErrorMsg((err as Error).message);
    } finally {
      setLoading(false);
    }
  }

  async function handleRegister(e: React.FormEvent) {
    e.preventDefault();
    setErrorMsg(null);
    setInfoMsg(null);
    setLoading(true);
    try {
      const res = await fetch("/api/auth/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          fullName,
          email: regEmail,
          password: regPassword,
          acceptEthicalUse,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        setErrorMsg(data.error || "Registration failed");
        return;
      }
      window.location.assign("/");
    } catch (err) {
      setErrorMsg((err as Error).message);
    } finally {
      setLoading(false);
    }
  }

  async function handleRequestReset(e: React.FormEvent) {
    e.preventDefault();
    setErrorMsg(null);
    setInfoMsg(null);
    setLoading(true);
    try {
      const res = await fetch("/api/auth/reset-password", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: resetEmail }),
      });
      const data = await res.json();
      if (!res.ok) {
        setErrorMsg(data.error || "Request failed");
        return;
      }
      setInfoMsg(
        data.localDevResetToken
          ? `Local dev reset token issued: ${data.localDevResetToken} (paste below to complete reset)`
          : data.message
      );
      if (data.localDevResetToken) {
        setResetToken(data.localDevResetToken);
      }
    } catch (err) {
      setErrorMsg((err as Error).message);
    } finally {
      setLoading(false);
    }
  }

  async function handleCompleteReset(e: React.FormEvent) {
    e.preventDefault();
    setErrorMsg(null);
    setInfoMsg(null);
    setLoading(true);
    try {
      const res = await fetch("/api/auth/reset-password", {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token: resetToken, newPassword: newResetPassword }),
      });
      const data = await res.json();
      if (!res.ok) {
        setErrorMsg(data.error || "Password reset failed");
        return;
      }
      setInfoMsg("Password updated and prior sessions invalidated. Sign in with your new password.");
      setTab("login");
    } catch (err) {
      setErrorMsg((err as Error).message);
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="min-h-screen flex items-center justify-center bg-background sentinel-grid-bg p-4 sm:p-6">
      <div className="grid w-full max-w-5xl grid-cols-1 lg:grid-cols-12 overflow-hidden rounded-2xl border border-amber-300/80 dark:border-border bg-card shadow-xl">
        {/* Bright Sunlit Golden Brand & Ethics Panel */}
        <div className="lg:col-span-5 flex flex-col justify-between bg-gradient-to-br from-amber-100 via-yellow-50 to-amber-50 dark:from-stone-900 dark:via-stone-950 dark:to-stone-900 p-8 text-stone-900 dark:text-stone-100 border-b lg:border-b-0 lg:border-r border-amber-300/80 dark:border-border">
          <div>
            <div className="inline-flex items-center gap-2 rounded-lg border border-amber-500/40 bg-amber-400/25 dark:bg-amber-500/15 px-3 py-1.5 text-xs font-mono font-bold text-amber-950 dark:text-amber-200 shadow-sm">
              <Shield className="h-4 w-4 text-amber-800 dark:text-amber-300" />
              <span>SENTINEL OSINT // WORKSPACE</span>
            </div>
            <h1 className="mt-6 text-2xl sm:text-3xl font-extrabold tracking-tight text-stone-950 dark:text-white leading-snug">
              Defensive Open-Source Intelligence & Threat Correlation
            </h1>
            <p className="mt-3.5 text-sm leading-relaxed text-stone-700 dark:text-stone-300">
              Centralized public-source reconnaissance, DNS/RDAP/TLS verification, passive CT log
              research, sandboxed document forensics, and provenance-backed reporting for authorized
              analysts.
            </p>
          </div>

          <div className="mt-8 space-y-3.5 text-xs">
            <div className="rounded-xl border border-amber-300/90 bg-white/85 dark:border-stone-700 dark:bg-stone-900/80 p-4 shadow-sm">
              <div className="text-sm font-bold text-amber-900 dark:text-amber-300">
                Row-Level Workspace Isolation
              </div>
              <p className="mt-1 text-xs leading-relaxed text-stone-700 dark:text-stone-300">
                Cases, investigations, and reports are isolated per workspace via PostgreSQL Row
                Level Security and server-verified sessions.
              </p>
            </div>
            <div className="rounded-xl border border-amber-400/80 bg-amber-50/90 dark:border-amber-500/30 dark:bg-amber-500/10 p-4 shadow-sm">
              <div className="text-sm font-bold text-amber-950 dark:text-amber-200">
                Monitored & Lawful Use Notice
              </div>
              <p className="mt-1 text-xs leading-relaxed text-stone-700 dark:text-stone-300">
                Access is logged for security and compliance. Unauthorized scanning, credential
                harvesting, or private-person profiling is strictly prohibited.
              </p>
            </div>
          </div>
        </div>

        {/* Interactive Authentication Panel */}
        <div className="lg:col-span-7 p-8">
          <div className="flex flex-wrap gap-2 border-b border-border pb-4 mb-6" role="tablist">
            <button
              type="button"
              role="tab"
              aria-selected={tab === "login"}
              onClick={() => {
                setTab("login");
                setErrorMsg(null);
              }}
              className={`rounded-lg px-4 py-2 text-sm font-bold transition-all ${
                tab === "login"
                  ? "bg-amber-100 text-amber-950 border border-amber-400 shadow-sm dark:bg-amber-500/20 dark:text-amber-200 dark:border-amber-500/40"
                  : "text-muted-foreground hover:bg-secondary hover:text-foreground"
              }`}
            >
              Analyst Sign In
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={tab === "register"}
              onClick={() => {
                setTab("register");
                setErrorMsg(null);
              }}
              className={`rounded-lg px-4 py-2 text-sm font-bold transition-all ${
                tab === "register"
                  ? "bg-amber-100 text-amber-950 border border-amber-400 shadow-sm dark:bg-amber-500/20 dark:text-amber-200 dark:border-amber-500/40"
                  : "text-muted-foreground hover:bg-secondary hover:text-foreground"
              }`}
            >
              Create Account
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={tab === "reset"}
              onClick={() => {
                setTab("reset");
                setErrorMsg(null);
              }}
              className={`rounded-lg px-4 py-2 text-sm font-bold transition-all ${
                tab === "reset"
                  ? "bg-amber-100 text-amber-950 border border-amber-400 shadow-sm dark:bg-amber-500/20 dark:text-amber-200 dark:border-amber-500/40"
                  : "text-muted-foreground hover:bg-secondary hover:text-foreground"
              }`}
            >
              Password Reset
            </button>
          </div>

          {errorMsg && (
            <div
              role="alert"
              className="mb-5 flex items-start gap-2.5 rounded-xl border border-red-300 bg-red-50 p-3.5 text-sm text-red-900 dark:border-red-500/40 dark:bg-red-500/10 dark:text-red-200"
            >
              <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5 text-red-600 dark:text-red-400" />
              <span>{errorMsg}</span>
            </div>
          )}

          {infoMsg && (
            <div className="mb-5 flex items-start gap-2.5 rounded-xl border border-emerald-300 bg-emerald-50 p-3.5 text-sm text-emerald-900 dark:border-emerald-500/40 dark:bg-emerald-500/10 dark:text-emerald-200">
              <CheckCircle2 className="h-4 w-4 shrink-0 mt-0.5 text-emerald-700 dark:text-emerald-300" />
              <span className="break-all font-mono text-xs">{infoMsg}</span>
            </div>
          )}

          {tab === "login" && (
            <form onSubmit={handleLogin} className="space-y-4">
              <div>
                <label htmlFor="login-email" className="block text-sm font-semibold text-foreground mb-1.5">
                  Analyst Email
                </label>
                <input
                  id="login-email"
                  type="email"
                  required
                  value={loginEmail}
                  onChange={(e) => setLoginEmail(e.target.value)}
                  placeholder="analyst@organization.org"
                  className="w-full rounded-lg border border-input bg-background px-3.5 py-2.5 text-sm text-foreground focus:border-amber-500 focus:ring-2 focus:ring-amber-400/35 focus:outline-none"
                />
              </div>

              <div>
                <label htmlFor="login-password" className="block text-sm font-semibold text-foreground mb-1.5">
                  Password
                </label>
                <input
                  id="login-password"
                  type="password"
                  required
                  value={loginPassword}
                  onChange={(e) => setLoginPassword(e.target.value)}
                  placeholder="Enter your password"
                  className="w-full rounded-lg border border-input bg-background px-3.5 py-2.5 text-sm text-foreground focus:border-amber-500 focus:ring-2 focus:ring-amber-400/35 focus:outline-none"
                />
              </div>

              {needsMfa && (
                <div>
                  <label htmlFor="login-totp" className="block text-sm font-semibold mb-1.5 text-amber-800 dark:text-amber-300">
                    Authenticator or Recovery Code
                  </label>
                  <input
                    id="login-totp"
                    type="text"
                    autoComplete="one-time-code"
                    autoFocus
                    maxLength={40}
                    value={loginTotp}
                    onChange={(e) => setLoginTotp(e.target.value)}
                    placeholder="123456"
                    className="w-full rounded-lg border border-amber-500 bg-background px-3.5 py-2.5 text-sm font-mono tracking-widest focus:outline-none"
                  />
                  <p className="mt-1.5 text-xs text-muted-foreground">
                    Lost your authenticator? Enter one of your recovery codes instead.
                  </p>
                </div>
              )}

              <button
                type="submit"
                disabled={loading}
                className="flex w-full items-center justify-center gap-2 rounded-lg bg-gradient-to-r from-amber-400 via-amber-500 to-yellow-500 border border-amber-600/30 px-4 py-3 text-sm font-bold text-stone-950 shadow-sm hover:from-amber-500 hover:to-amber-400 disabled:opacity-50 transition-all"
              >
                <Lock className="h-4 w-4" />
                <span>{loading ? "Verifying Session..." : "Sign In to Workspace"}</span>
              </button>
            </form>
          )}

          {tab === "register" && (
            <form onSubmit={handleRegister} className="space-y-4">
              <div>
                <label htmlFor="reg-name" className="block text-sm font-semibold text-foreground mb-1.5">
                  Investigator Name
                </label>
                <input
                  id="reg-name"
                  type="text"
                  required
                  minLength={2}
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                  placeholder="Alex Mercer"
                  className="w-full rounded-lg border border-input bg-background px-3.5 py-2.5 text-sm text-foreground focus:border-amber-500 focus:ring-2 focus:ring-amber-400/35 focus:outline-none"
                />
              </div>

              <div>
                <label htmlFor="reg-email" className="block text-sm font-semibold text-foreground mb-1.5">
                  Email Address
                </label>
                <input
                  id="reg-email"
                  type="email"
                  required
                  value={regEmail}
                  onChange={(e) => setRegEmail(e.target.value)}
                  placeholder="alex@security-team.org"
                  className="w-full rounded-lg border border-input bg-background px-3.5 py-2.5 text-sm text-foreground focus:border-amber-500 focus:ring-2 focus:ring-amber-400/35 focus:outline-none"
                />
              </div>

              <div>
                <div className="flex items-center justify-between mb-1.5">
                  <label htmlFor="reg-password" className="text-sm font-semibold text-foreground">
                    Password (min 10 chars, upper, lower, digit)
                  </label>
                  <button
                    type="button"
                    onClick={generateStrongPassword}
                    className="inline-flex items-center gap-1 text-xs font-semibold text-amber-800 dark:text-amber-300 hover:underline"
                  >
                    <Wand2 className="h-3.5 w-3.5" />
                    Generate Strong
                  </button>
                </div>
                <div className="relative">
                  <input
                    id="reg-password"
                    type={showRegPwd ? "text" : "password"}
                    required
                    minLength={10}
                    value={regPassword}
                    onChange={(e) => setRegPassword(e.target.value)}
                    placeholder="Minimum 10 characters"
                    className="w-full rounded-lg border border-input bg-background px-3.5 py-2.5 pr-10 text-sm font-mono text-foreground focus:border-amber-500 focus:ring-2 focus:ring-amber-400/35 focus:outline-none"
                  />
                  <button
                    type="button"
                    onClick={() => setShowRegPwd(!showRegPwd)}
                    className="absolute right-3 top-1/2 -translate-y-1/2 text-muted-foreground hover:text-foreground"
                    aria-label="Toggle password visibility"
                  >
                    {showRegPwd ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                  </button>
                </div>
              </div>

              <label className="flex items-start gap-3 rounded-xl border border-amber-300 bg-amber-50/70 dark:border-border dark:bg-secondary/40 p-3.5 text-xs cursor-pointer">
                <input
                  type="checkbox"
                  checked={acceptEthicalUse}
                  onChange={(e) => setAcceptEthicalUse(e.target.checked)}
                  className="mt-0.5 h-4 w-4 rounded border-input accent-amber-500"
                />
                <span className="text-xs leading-relaxed text-foreground/90">
                  <strong className="text-foreground">Lawful & Responsible-Use Attestation:</strong>{" "}
                  I confirm that all investigations conducted in this workspace are restricted to
                  publicly available sources and authorized defensive scope, and I acknowledge
                  monitored security audit logging.
                </span>
              </label>

              <button
                type="submit"
                disabled={loading}
                className="flex w-full items-center justify-center gap-2 rounded-lg bg-gradient-to-r from-amber-400 via-amber-500 to-yellow-500 border border-amber-600/30 px-4 py-3 text-sm font-bold text-stone-950 shadow-sm hover:from-amber-500 hover:to-amber-400 disabled:opacity-50 transition-all"
              >
                <Shield className="h-4 w-4" />
                <span>{loading ? "Provisioning Workspace..." : "Create Isolated Workspace"}</span>
              </button>
            </form>
          )}

          {tab === "reset" && (
            <div className="space-y-5">
              <form onSubmit={handleRequestReset} className="space-y-3.5">
                <div>
                  <label htmlFor="reset-email" className="block text-sm font-semibold text-foreground mb-1.5">
                    Account Email
                  </label>
                  <input
                    id="reset-email"
                    type="email"
                    required
                    value={resetEmail}
                    onChange={(e) => setResetEmail(e.target.value)}
                    placeholder="analyst@organization.org"
                    className="w-full rounded-lg border border-input bg-background px-3.5 py-2.5 text-sm text-foreground focus:border-amber-500 focus:ring-2 focus:ring-amber-400/35 focus:outline-none"
                  />
                </div>
                <button
                  type="submit"
                  disabled={loading}
                  className="flex w-full items-center justify-center gap-2 rounded-lg border border-amber-400 bg-amber-100 px-4 py-2.5 text-sm font-bold text-amber-950 hover:bg-amber-200 dark:border-amber-500/40 dark:bg-amber-500/20 dark:text-amber-200 transition-colors"
                >
                  <KeyRound className="h-4 w-4" />
                  <span>Request Reset Token</span>
                </button>
              </form>

              <form onSubmit={handleCompleteReset} className="space-y-3.5 border-t border-border pt-5">
                <div>
                  <label htmlFor="reset-token" className="block text-sm font-semibold text-foreground mb-1.5">
                    Reset Token
                  </label>
                  <input
                    id="reset-token"
                    type="text"
                    required
                    value={resetToken}
                    onChange={(e) => setResetToken(e.target.value)}
                    placeholder="Paste issued reset token"
                    className="w-full rounded-lg border border-input bg-background px-3.5 py-2.5 text-sm font-mono text-foreground focus:border-amber-500 focus:ring-2 focus:ring-amber-400/35 focus:outline-none"
                  />
                </div>
                <div>
                  <label htmlFor="reset-new-pwd" className="block text-sm font-semibold text-foreground mb-1.5">
                    New Password
                  </label>
                  <input
                    id="reset-new-pwd"
                    type="password"
                    required
                    minLength={10}
                    value={newResetPassword}
                    onChange={(e) => setNewResetPassword(e.target.value)}
                    placeholder="Min 10 chars, upper, lower, digit"
                    className="w-full rounded-lg border border-input bg-background px-3.5 py-2.5 text-sm font-mono text-foreground focus:border-amber-500 focus:ring-2 focus:ring-amber-400/35 focus:outline-none"
                  />
                </div>
                <button
                  type="submit"
                  disabled={loading}
                  className="w-full rounded-lg bg-gradient-to-r from-amber-400 via-amber-500 to-yellow-500 border border-amber-600/30 px-4 py-3 text-sm font-bold text-stone-950 shadow-sm hover:from-amber-500 hover:to-amber-400"
                >
                  Complete Password Reset
                </button>
              </form>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
