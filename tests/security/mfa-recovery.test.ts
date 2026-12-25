import { NextRequest } from "next/server";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { resetTestDatabase, withServiceRoleDb, withUserRls } from "@/lib/db";
import {
  confirmAndEnableTotpMfa,
  countRemainingRecoveryCodes,
  disableTotpMfa,
  enrollUserTotpMfa,
  loginUserAccount,
  regenerateRecoveryCodes,
  registerUserAccount,
  resolveUserFromSessionToken,
} from "@/lib/auth/session";
import { computeTotpCode } from "@/lib/auth/totp";
import { DELETE as disableMfa, GET as getMfa, PUT as confirmMfa } from "@/app/api/auth/mfa/route";
import { POST as newCodes } from "@/app/api/auth/mfa/recovery-codes/route";

const mocks = vi.hoisted(() => ({ sessionToken: undefined as string | undefined }));
vi.mock("next/headers", () => ({
  cookies: async () => ({
    get: () => (mocks.sessionToken ? { value: mocks.sessionToken } : undefined),
  }),
}));

const email = "recovery@example.com";
const password = "StrongPassword99!";
const WRONG = "AAAA-BBBB-CCCC-DDDD";
const next = (secret: string) => computeTotpCode(secret, Date.now() + 30_000);
const outcome = (p: Promise<unknown>) => p.then(() => "OK", (e) => e.code as string);
const login = (totpCode?: string) => outcome(loginUserAccount({ email, password, totpCode }));

const register = (address = email) =>
  registerUserAccount({ email: address, fullName: "Recovery Analyst", password, acceptEthicalUse: true });

async function registerWithMfa(address = email) {
  const { user, sessionToken } = await register(address);
  const { secret } = await enrollUserTotpMfa(user.id, address, { password });
  const codes = await confirmAndEnableTotpMfa(user.id, computeTotpCode(secret));
  return { user, sessionToken, secret, codes };
}

const request = (method: string, body?: unknown) =>
  new NextRequest("http://localhost/api/auth/mfa", { method, body: body ? JSON.stringify(body) : undefined });

describe("MFA recovery codes and turning MFA off", () => {
  beforeEach(async () => {
    await resetTestDatabase();
    mocks.sessionToken = undefined;
  });

  it("issues 10 unique codes when MFA is confirmed and stores only hashes", async () => {
    const { user, codes } = await registerWithMfa();
    expect(new Set(codes).size).toBe(10);
    for (const code of codes) expect(code).toMatch(/^([A-Z2-7]{4}-){3}[A-Z2-7]{4}$/);
    expect(await countRemainingRecoveryCodes(user.id)).toBe(10);

    const stored = await withServiceRoleDb((tx) => tx.query("SELECT * FROM public.local_auth_recovery_codes"));
    const dump = JSON.stringify(stored.rows);
    for (const code of codes) {
      expect(dump).not.toContain(code);
      expect(dump).not.toContain(code.replace(/-/g, ""));
    }
    await expect(
      withUserRls(user.id, (tx) => tx.query("SELECT * FROM public.local_auth_recovery_codes"))
    ).rejects.toThrow(/permission denied/);
  });

  it("signs in once per code, in any common format, and only for the right account", async () => {
    const { user, codes } = await registerWithMfa();
    const other = await registerWithMfa("other@example.com");

    expect(await login(other.codes[0])).toBe("INVALID_MFA");
    expect(await login(codes[0])).toBe("OK");
    expect(await login(codes[0])).toBe("INVALID_MFA");
    expect(await login(` ${codes[1].replace(/O/g, "0").replace(/I/g, "1").toLowerCase().replace(/-/g, " ")} `)).toBe("OK");
    expect(await countRemainingRecoveryCodes(user.id)).toBe(8);
    expect(await countRemainingRecoveryCodes(other.user.id)).toBe(10);

    const parallel = await Promise.all([login(codes[2]), login(codes[2]), login(codes[2])]);
    expect(parallel.filter((r) => r === "OK")).toHaveLength(1);
  });

  it("counts wrong recovery codes toward the lockout, which also blocks valid ones", async () => {
    const { user, codes } = await registerWithMfa();
    for (let i = 0; i < 5; i++) expect(await login(WRONG)).toBe("INVALID_MFA");
    expect(await login(codes[0])).toBe("ACCOUNT_LOCKED");
    expect(await countRemainingRecoveryCodes(user.id)).toBe(10);
  });

  it("lets someone who lost their phone replace the authenticator, which issues new codes", async () => {
    const { user, codes: oldCodes } = await registerWithMfa();
    const { secret } = await enrollUserTotpMfa(user.id, email, { password, currentCode: oldCodes[0] });
    // Until the replacement is confirmed, the old codes still work
    expect(await login(oldCodes[1])).toBe("OK");
    const newCodesList = await confirmAndEnableTotpMfa(user.id, computeTotpCode(secret));
    expect(await login(oldCodes[2])).toBe("INVALID_MFA");
    expect(await login(newCodesList[0])).toBe("OK");
  });

  it("regenerates codes only with the password and a code, replacing the old set", async () => {
    const { user, secret, codes } = await registerWithMfa();
    const regenerate = (input: { password: string; currentCode?: string }) =>
      outcome(regenerateRecoveryCodes(user.id, input));
    expect(await regenerate({ password })).toBe("MFA_REQUIRED");
    expect(await regenerate({ password: "WrongPassword1", currentCode: next(secret) })).toBe("INVALID_PASSWORD");
    expect(await regenerate({ password, currentCode: WRONG })).toBe("INVALID_MFA");

    const fresh = await regenerateRecoveryCodes(user.id, { password, currentCode: next(secret) });
    expect(fresh).toHaveLength(10);
    expect(await login(codes[0])).toBe("INVALID_MFA");
    expect(await login(fresh[0])).toBe("OK");
  });

  it("turns MFA off only with the password and a code, and clears all MFA data", async () => {
    const { user, sessionToken, codes } = await registerWithMfa();
    const disable = (input: { password: string; currentCode?: string }) =>
      outcome(disableTotpMfa(user.id, input));
    expect(await disable({ password })).toBe("MFA_REQUIRED");
    expect(await disable({ password: "WrongPassword1", currentCode: codes[0] })).toBe("INVALID_PASSWORD");
    expect(await disable({ password, currentCode: WRONG })).toBe("INVALID_MFA");
    expect((await resolveUserFromSessionToken(sessionToken))?.mfaEnabled).toBe(true);

    expect(await disable({ password, currentCode: codes[0] })).toBe("OK");
    expect((await resolveUserFromSessionToken(sessionToken))?.mfaEnabled).toBe(false);
    expect(await countRemainingRecoveryCodes(user.id)).toBe(0);
    const stored = await withServiceRoleDb((tx) =>
      tx.query(
        "SELECT totp_secret_encrypted, pending_totp_secret_encrypted, totp_last_used_step FROM public.local_auth_credentials"
      )
    );
    expect(Object.values(stored.rows[0]).every((v) => v === null)).toBe(true);
    expect(await login()).toBe("OK");

    expect(await disable({ password })).toBe("MFA_NOT_ENABLED");
    expect(await outcome(regenerateRecoveryCodes(user.id, { password }))).toBe("MFA_NOT_ENABLED");

    // MFA can be turned on again
    const { secret } = await enrollUserTotpMfa(user.id, email, { password });
    expect(await confirmAndEnableTotpMfa(user.id, computeTotpCode(secret))).toHaveLength(10);
    expect(await login()).toBe("MFA_REQUIRED");
  });

  it("records recovery code use, regeneration and MFA being turned off", async () => {
    const { user, codes } = await registerWithMfa();
    await login(codes[0]);
    const fresh = await regenerateRecoveryCodes(user.id, { password, currentCode: codes[1] });
    await disableTotpMfa(user.id, { password, currentCode: fresh[0] });
    const audit = await withServiceRoleDb((tx) =>
      tx.query<{ action: string; metadata: unknown }>("SELECT action, metadata FROM public.audit_events")
    );
    const actions = audit.rows.map((r) => r.action);
    expect(actions.filter((a) => a === "auth.recovery_code_used")).toHaveLength(3);
    expect(actions).toContain("auth.recovery_codes_regenerated");
    expect(actions).toContain("auth.mfa_disabled");
    for (const code of [...codes, ...fresh]) expect(JSON.stringify(audit.rows)).not.toContain(code);
  });

  it("exposes the flow through the API and rejects requests that have only a session", async () => {
    expect((await getMfa()).status).toBe(401);
    expect((await disableMfa(request("DELETE", { password }))).status).toBe(401);

    const { user, sessionToken } = await register();
    mocks.sessionToken = sessionToken;
    const { secret } = await enrollUserTotpMfa(user.id, email, { password });
    const confirmed = await confirmMfa(request("PUT", { code: computeTotpCode(secret) }));
    const { recoveryCodes } = await confirmed.json();
    expect(recoveryCodes).toHaveLength(10);
    expect(await (await getMfa()).json()).toEqual({ enabled: true, recoveryCodesRemaining: 10 });

    expect((await disableMfa(request("DELETE"))).status).toBe(400);
    expect((await disableMfa(request("DELETE", { password }))).status).toBe(403);
    expect((await newCodes(request("POST", { password }))).status).toBe(403);
    const fresh = await (
      await newCodes(request("POST", { password, currentCode: recoveryCodes[0] }))
    ).json();
    expect(fresh.recoveryCodes).toHaveLength(10);
    expect(
      (await disableMfa(request("DELETE", { password, currentCode: fresh.recoveryCodes[0] }))).status
    ).toBe(200);
    expect(await (await getMfa()).json()).toEqual({ enabled: false, recoveryCodesRemaining: 0 });
  });
});
