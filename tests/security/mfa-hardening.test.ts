import { NextRequest } from "next/server";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { resetTestDatabase, withServiceRoleDb } from "@/lib/db";
import {
  completePasswordReset,
  confirmAndEnableTotpMfa,
  enrollUserTotpMfa,
  loginUserAccount,
  registerUserAccount,
  requestPasswordResetToken,
} from "@/lib/auth/session";
import { computeTotpCode } from "@/lib/auth/totp";
import { POST as startEnrollment } from "@/app/api/auth/mfa/route";

const mocks = vi.hoisted(() => ({ sessionToken: undefined as string | undefined }));
vi.mock("next/headers", () => ({
  cookies: async () => ({
    get: () => (mocks.sessionToken ? { value: mocks.sessionToken } : undefined),
  }),
}));

const email = "mfa@example.com";
const password = "StrongPassword99!";
const now = (secret: string) => computeTotpCode(secret);
/** The next time step: still accepted, and not yet used by an earlier call. */
const next = (secret: string) => computeTotpCode(secret, Date.now() + 30_000);
const wrong = (secret: string) => {
  const valid = [-60, -30, 0, 30, 60].map((s) => computeTotpCode(secret, Date.now() + s * 1000));
  return ["000000", "111111", "222222", "333333", "444444", "555555"].find((c) => !valid.includes(c))!;
};
const outcome = (p: Promise<unknown>) => p.then(() => "OK", (e) => e.code as string);
const login = (totpCode?: string, pwd = password) =>
  outcome(loginUserAccount({ email, password: pwd, totpCode }));

async function registerWithMfa() {
  const { user, sessionToken } = await registerUserAccount({
    email,
    fullName: "MFA Analyst",
    password,
    acceptEthicalUse: true,
  });
  const { secret } = await enrollUserTotpMfa(user.id, email, { password });
  await confirmAndEnableTotpMfa(user.id, now(secret));
  // Forget the confirmation code so each test controls which codes are used
  await setCredentials("totp_last_used_step = NULL");
  return { user, secret, sessionToken };
}

const setCredentials = (assignments: string) =>
  withServiceRoleDb((tx) => tx.query(`UPDATE public.local_auth_credentials SET ${assignments}`));

describe("MFA secret protection and lockout", () => {
  beforeEach(async () => {
    await resetTestDatabase();
    mocks.sessionToken = undefined;
  });

  it("requires the password to enroll and the current code to replace an authenticator", async () => {
    const { user } = await registerUserAccount({
      email,
      fullName: "MFA Analyst",
      password,
      acceptEthicalUse: true,
    });
    const enroll = (input: { password: string; currentCode?: string }) =>
      outcome(enrollUserTotpMfa(user.id, email, input));

    expect(await enroll({ password: "WrongPassword1" })).toBe("INVALID_PASSWORD");
    const { secret } = await enrollUserTotpMfa(user.id, email, { password });
    await confirmAndEnableTotpMfa(user.id, now(secret));

    expect(await enroll({ password })).toBe("MFA_REQUIRED");
    expect(await enroll({ password, currentCode: wrong(secret) })).toBe("INVALID_MFA");
    expect(await enroll({ password: "WrongPassword1", currentCode: next(secret) })).toBe("INVALID_PASSWORD");
    expect(await enroll({ password, currentCode: next(secret) })).toBe("OK");
  });

  it("keeps the current authenticator working until the replacement is confirmed", async () => {
    const { user, secret: oldSecret } = await registerWithMfa();
    const { secret: newSecret } = await enrollUserTotpMfa(user.id, email, {
      password,
      currentCode: now(oldSecret),
    });

    expect(await login(now(newSecret))).toBe("INVALID_MFA");
    expect(await login(next(oldSecret))).toBe("OK");

    expect(await outcome(confirmAndEnableTotpMfa(user.id, wrong(newSecret)))).toBe("INVALID_MFA_CODE");
    await confirmAndEnableTotpMfa(user.id, now(newSecret));
    await setCredentials("totp_last_used_step = NULL");
    expect(await login(now(oldSecret))).toBe("INVALID_MFA");
    expect(await login(next(newSecret))).toBe("OK");
    // A confirmed secret cannot be confirmed again
    expect(await outcome(confirmAndEnableTotpMfa(user.id, next(newSecret)))).toBe("MFA_NOT_INITIATED");
  });

  it("locks the account after 5 wrong codes, and unlocks it once the lockout ends", async () => {
    const { secret } = await registerWithMfa();
    for (let i = 0; i < 5; i++) expect(await login(wrong(secret))).toBe("INVALID_MFA");
    expect(await login(now(secret))).toBe("ACCOUNT_LOCKED");

    await setCredentials("locked_until = NOW() - INTERVAL '1 second'");
    // One mistake after the lockout must not lock the account again
    expect(await login(wrong(secret))).toBe("INVALID_MFA");
    expect(await login(now(secret))).toBe("OK");
  });

  it("counts wrong passwords and wrong codes together, and holds under parallel guesses", async () => {
    const { user, secret } = await registerWithMfa();
    expect(await login(undefined, "WrongPassword1")).toBe("INVALID_CREDENTIALS");
    expect(await outcome(enrollUserTotpMfa(user.id, email, { password: "WrongPassword1" }))).toBe("INVALID_PASSWORD");
    const results = await Promise.all(Array.from({ length: 10 }, () => login(wrong(secret))));
    expect(results.filter((r) => r === "INVALID_MFA")).toHaveLength(3);
    expect(results.filter((r) => r === "ACCOUNT_LOCKED")).toHaveLength(7);
    // The lockout also covers MFA changes made from a signed-in session
    expect(
      await outcome(enrollUserTotpMfa(user.id, email, { password, currentCode: now(secret) }))
    ).toBe("ACCOUNT_LOCKED");
  });

  it("rejects a code that was already used", async () => {
    const { secret } = await registerWithMfa();
    const code = now(secret);
    expect(await login(code)).toBe("OK");
    expect(await login(code)).toBe("INVALID_MFA");
    expect(await login(next(secret))).toBe("OK");
  });

  it("does not let a password reset clear an MFA lockout", async () => {
    const { secret } = await registerWithMfa();
    for (let i = 0; i < 5; i++) await login(wrong(secret));
    const { localDevResetToken } = await requestPasswordResetToken(email);
    await completePasswordReset(localDevResetToken!, "AnotherPassword1");
    expect(await login(now(secret), "AnotherPassword1")).toBe("ACCOUNT_LOCKED");
  });

  it("rejects an API request that has only a session", async () => {
    const { sessionToken, secret } = await registerWithMfa();
    mocks.sessionToken = sessionToken;
    const post = (body?: string) =>
      startEnrollment(new NextRequest("http://localhost/api/auth/mfa", { method: "POST", body }));
    expect((await post()).status).toBe(400);
    expect((await post("{}")).status).toBe(400);
    expect((await post(JSON.stringify({ password }))).status).toBe(403);
    expect(await login(now(secret))).toBe("OK");
  });
});
