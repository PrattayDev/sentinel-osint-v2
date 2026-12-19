import { describe, expect, it, beforeEach, vi } from "vitest";
import { AppError, handleApiError } from "@/lib/api-helpers";
import { combineAbortSignals, toSafeIsoTimestamp } from "@/lib/utils";
import { detectTargetType } from "@/lib/providers/validators";
import { resetTestDatabase, withServiceRoleDb } from "@/lib/db";
import { registerUserAccount, loginUserAccount, requestPasswordResetToken } from "@/lib/auth/session";
import { sendPasswordResetEmail } from "@/lib/email/resend";
import { executeUniversalInvestigation, rerunInvestigation } from "@/lib/engine/orchestrator";
import type { OsintProvider } from "@/lib/providers/types";

describe("Bug Regression Suite — Error Handling, Signals, Validators, Auth & Engine Fault Isolation", () => {
  it("maps AppError and malformed JSON SyntaxError to proper HTTP status codes and redacts 500s in production", async () => {
    const notFoundRes = handleApiError(new AppError("Case not found", 404, "NOT_FOUND"));
    expect(notFoundRes.status).toBe(404);
    expect((await notFoundRes.json()).code).toBe("NOT_FOUND");

    const badJsonRes = handleApiError(new SyntaxError("Unexpected token } in JSON"));
    expect(badJsonRes.status).toBe(400);
    expect((await badJsonRes.json()).code).toBe("INVALID_JSON");

    const prevEnv = process.env.NODE_ENV;
    (process.env as Record<string, string | undefined>).NODE_ENV = "production";
    try {
      const prodErrRes = handleApiError(new Error("relation \"secret_table\" does not exist"));
      expect(prodErrRes.status).toBe(500);
      const body = await prodErrRes.json();
      expect(body.error).not.toContain("secret_table");
      expect(body.code).toBe("INTERNAL_ERROR");
    } finally {
      (process.env as Record<string, string | undefined>).NODE_ENV = prevEnv;
    }
  });

  it("sanitizes untrusted timestamps safely into ISO-8601 UTC strings", () => {
    const fallback = "2026-01-01T00:00:00.000Z";
    expect(toSafeIsoTimestamp("2026-05-10T12:00:00Z", fallback)).toBe("2026-05-10T12:00:00.000Z");
    expect(toSafeIsoTimestamp(new Date("2026-05-10T12:00:00Z"), fallback)).toBe("2026-05-10T12:00:00.000Z");
    expect(toSafeIsoTimestamp("Unknown", fallback)).toBe(fallback);
    expect(toSafeIsoTimestamp("not-a-valid-date", fallback)).toBe(fallback);
    expect(toSafeIsoTimestamp(null, fallback)).toBe(fallback);
  });

  it("enforces timeout via combineAbortSignals even when a live caller signal is present", async () => {
    const callerCtrl = new AbortController();
    const combined = combineAbortSignals(callerCtrl.signal, 40);
    expect(combined.aborted).toBe(false);
    await new Promise((r) => setTimeout(r, 90));
    expect(combined.aborted).toBe(true);
    expect(callerCtrl.signal.aborted).toBe(false);

    const callerCtrl2 = new AbortController();
    const combined2 = combineAbortSignals(callerCtrl2.signal, 5_000);
    callerCtrl2.abort();
    expect(combined2.aborted).toBe(true);
  });

  it("auto-detects FQDNs with trailing dots and Unicode IDN domains", () => {
    expect(detectTargetType("example.com.")).toBe("domain");
    expect(detectTargetType("münchen.de")).toBe("domain");
    expect(detectTargetType("1.1.1.1")).toBe("ip");
    expect(detectTargetType("https://example.com/path")).toBe("url");
  });

  describe("Database-backed Engine & Auth Regression Tests", () => {
    beforeEach(async () => {
      await resetTestDatabase();
    });

    it("isolates uncaught provider exceptions and malformed provider timestamps without stranding jobs in running state", async () => {
      const { user } = await registerUserAccount({
        email: "fault-isolation@sentinel.local",
        fullName: "Fault Analyst",
        password: "StrongPassword99!",
        acceptEthicalUse: true,
      });

      const crashingProvider: OsintProvider<string> = {
        id: "crashing-adapter",
        name: "Simulated Crashing Adapter",
        category: "Test",
        supportedTypes: ["domain"],
        requiresApiKey: false,
        apiKeyEnvVars: [],
        freeTierAvailable: true,
        commercialNote: "Test",
        dataSentDisclosure: "None",
        isExternalSubmission: false,
        isConfigured: () => true,
        validateInput: () => {
          throw new Error("Simulated unexpected uncaught crash");
        },
        execute: async () => {
          throw new Error("Should not reach execute");
        },
      };

      const badTimestampProvider: OsintProvider<string> = {
        id: "weird-date-adapter",
        name: "Weird Timestamp Adapter",
        category: "Test",
        supportedTypes: ["domain"],
        requiresApiKey: false,
        apiKeyEnvVars: [],
        freeTierAvailable: true,
        commercialNote: "Test",
        dataSentDisclosure: "None",
        isExternalSubmission: false,
        isConfigured: () => true,
        validateInput: (v) => String(v),
        execute: async (_v, ctx) => ({
          providerId: "weird-date-adapter",
          providerName: "Weird Timestamp Adapter",
          status: "completed",
          findings: [
            {
              providerId: "weird-date-adapter",
              module: "domain",
              featureCode: "DOM-01",
              category: "Test",
              title: "Valid Finding With Weird Date",
              summary: "Provider returned non-ISO date string.",
              severity: "info",
              confidence: "high",
              sensitivity: "public",
              attributes: {},
              observedAt: "Unknown",
              queriedAt: "invalid-ts",
              dedupKey: `weird:${ctx.canonicalTarget}`,
            },
          ],
          entities: [],
          relationships: [],
          sources: [],
          observedAt: "Unknown",
          queriedAt: "Unknown",
          durationMs: 5,
          errors: [],
          confidence: "high",
          sensitivity: "public",
        }),
      };

      const res = await executeUniversalInvestigation({
        userId: user.id,
        workspaceId: user.defaultWorkspaceId,
        providerOverrides: [crashingProvider, badTimestampProvider],
        input: {
          targetType: "domain",
          targetValue: "example.com",
          scopePurpose: "Verify fault isolation and timestamp sanitization",
          authorizationConfirmed: true,
          externalDisclosureAccepted: true,
        },
      });

      expect(res).not.toBeNull();
      expect(res!.investigation.status).toBe("partial");
      expect(res!.findings.some((f) => f.title === "Valid Finding With Weird Date")).toBe(true);
      expect(
        res!.providerExecutions.some(
          (pe) => pe.provider_id === "crashing-adapter" && pe.status === "failed"
        )
      ).toBe(true);
    });

    it("resets failed login counter after a lockout window expires instead of re-locking on a single typo", async () => {
      const { user } = await registerUserAccount({
        email: "lockout-reset@sentinel.local",
        fullName: "Lockout Test",
        password: "StrongPassword99!",
        acceptEthicalUse: true,
      });

      // Simulate an account whose 5-attempt lockout expired 1 minute ago
      await withServiceRoleDb(async (tx) => {
        await tx.query(
          `UPDATE public.local_auth_credentials
           SET failed_login_attempts = 5, locked_until = NOW() - INTERVAL '1 minute'
           WHERE user_id = $1`,
          [user.id]
        );
      });

      // 1 wrong password after lockout expiration should fail with 401 INVALID_CREDENTIALS (not re-lock!)
      await expect(
        loginUserAccount({ email: "lockout-reset@sentinel.local", password: "WrongPassword1!" })
      ).rejects.toMatchObject({ code: "INVALID_CREDENTIALS" });

      // Immediately trying the real password should succeed (not 429 ACCOUNT_LOCKED!)
      const loginOk = await loginUserAccount({
        email: "lockout-reset@sentinel.local",
        password: "StrongPassword99!",
      });
      expect(loginOk.user.email).toBe("lockout-reset@sentinel.local");
      expect(loginOk.user.workspaceRole).toBe("owner");
    });

    it("rejects rerunInvestigation on missing UUID with 404 AppError", async () => {
      const { user } = await registerUserAccount({
        email: "rerun-check@sentinel.local",
        fullName: "Rerun Analyst",
        password: "StrongPassword99!",
        acceptEthicalUse: true,
      });

      await expect(
        rerunInvestigation(user.id, "00000000-0000-4000-8000-000000000000")
      ).rejects.toMatchObject({ statusCode: 404, code: "NOT_FOUND" });
    });

    it("fails honestly in production when RESEND_API_KEY is unset and dispatches Resend reset emails when configured", async () => {
      await registerUserAccount({
        email: "resend-check@sentinel.local",
        fullName: "Resend Analyst",
        password: "StrongPassword99!",
        acceptEthicalUse: true,
      });

      const prevEnv = process.env.NODE_ENV;
      const prevSecret = process.env.SESSION_SECRET;
      const prevResend = process.env.RESEND_API_KEY;
      const prevFrom = process.env.EMAIL_FROM;
      const fetchSpy = vi.spyOn(globalThis, "fetch");

      try {
        (process.env as Record<string, string | undefined>).NODE_ENV = "production";
        process.env.SESSION_SECRET = "a".repeat(64);
        delete process.env.RESEND_API_KEY;

        await expect(
          requestPasswordResetToken("resend-check@sentinel.local")
        ).rejects.toMatchObject({ statusCode: 503, code: "EMAIL_NOT_CONFIGURED" });

        process.env.RESEND_API_KEY = "re_test_123456789";
        process.env.EMAIL_FROM = "Sentinel OSINT <security@example.com>";
        fetchSpy.mockResolvedValueOnce(
          new Response(JSON.stringify({ id: "email_123" }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          })
        );

        const res = await requestPasswordResetToken("resend-check@sentinel.local");
        expect(res.issued).toBe(true);
        expect(res.emailSent).toBe(true);
        expect(res.localDevResetToken).toBeUndefined();
        expect(fetchSpy).toHaveBeenCalledTimes(1);
        const [url, init] = fetchSpy.mock.calls[0];
        expect(url).toBe("https://api.resend.com/emails");
        expect((init?.headers as Record<string, string>).Authorization).toBe("Bearer re_test_123456789");
        const sentPayload = JSON.parse(String(init?.body));
        expect(sentPayload.from).toBe("Sentinel OSINT <security@example.com>");
        expect(sentPayload.to).toEqual(["resend-check@sentinel.local"]);
        expect(sentPayload.html).toContain("/login?tab=reset&amp;token=");
      } finally {
        fetchSpy.mockRestore();
        (process.env as Record<string, string | undefined>).NODE_ENV = prevEnv;
        if (prevSecret === undefined) delete process.env.SESSION_SECRET;
        else process.env.SESSION_SECRET = prevSecret;
        if (prevResend === undefined) delete process.env.RESEND_API_KEY;
        else process.env.RESEND_API_KEY = prevResend;
        if (prevFrom === undefined) delete process.env.EMAIL_FROM;
        else process.env.EMAIL_FROM = prevFrom;
      }
    });

    it("throws EmailDeliveryError when Resend rejects an email", async () => {
      const prevResend = process.env.RESEND_API_KEY;
      const fetchSpy = vi.spyOn(globalThis, "fetch");
      try {
        process.env.RESEND_API_KEY = "re_test_bad";
        fetchSpy.mockResolvedValueOnce(
          new Response(JSON.stringify({ message: "Domain not verified" }), {
            status: 403,
            headers: { "Content-Type": "application/json" },
          })
        );
        await expect(
          sendPasswordResetEmail({ to: "user@example.com", resetToken: "tok_123" })
        ).rejects.toThrow("Domain not verified");
      } finally {
        fetchSpy.mockRestore();
        if (prevResend === undefined) delete process.env.RESEND_API_KEY;
        else process.env.RESEND_API_KEY = prevResend;
      }
    });
  });
});
