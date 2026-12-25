import { beforeEach, describe, expect, it } from "vitest";
import { resetTestDatabase, withAnonRls, withUserRls } from "@/lib/db";
import {
  registerUserAccount,
  loginUserAccount,
  resolveUserFromSessionToken,
  revokeSessionToken,
  requestPasswordResetToken,
  completePasswordReset,
  enrollUserTotpMfa,
  confirmAndEnableTotpMfa,
  deleteUserAccountHard,
  AuthError,
} from "@/lib/auth/session";
import { computeTotpCode } from "@/lib/auth/totp";
import { executeUniversalInvestigation, getInvestigationDetails } from "@/lib/engine/orchestrator";
import { localIdentityProvider } from "@/lib/providers/adapters/local-identity";
import { exportReportArtifact } from "@/lib/reports/generator";

describe("Authentication, Brute-Force Lockout, TOTP MFA & PostgreSQL Row-Level Security (RLS)", () => {
  beforeEach(async () => {
    await resetTestDatabase();
  });

  it("blocks unauthenticated (anon role) access to protected PostgreSQL tables", async () => {
    const { user } = await registerUserAccount({
      email: "owner@sentinel.local",
      fullName: "Owner Analyst",
      password: "ValidPassword123",
      acceptEthicalUse: true,
    });

    await executeUniversalInvestigation({
      userId: user.id,
      workspaceId: user.defaultWorkspaceId,
      providerOverrides: [localIdentityProvider],
      input: {
        targetType: "domain",
        targetValue: "example.com",
        scopePurpose: "RLS verification check",
        authorizationConfirmed: true,
      },
    });

    // Unauthenticated anon role must either face permission denied or return 0 rows
    const anonInv = await withAnonRls(async (tx) => {
      try {
        const res = await tx.query("SELECT * FROM public.investigations");
        return res.rows.length;
      } catch {
        return 0;
      }
    });
    expect(anonInv).toBe(0);

    await expect(
      withAnonRls((tx) => tx.query("SELECT * FROM public.local_auth_credentials"))
    ).rejects.toThrow();
  });

  it("enforces ethical-use acceptance on signup, supports login/logout, password reset, MFA, and brute-force lockout", async () => {
    // Reject signup without ethical-use acceptance
    await expect(
      registerUserAccount({
        email: "noethics@sentinel.local",
        fullName: "Bad Actor",
        password: "ValidPassword123",
        acceptEthicalUse: false,
      })
    ).rejects.toThrow();

    const reg = await registerUserAccount({
      email: "alice@sentinel.local",
      fullName: "Alice SecOps",
      password: "AlicePassword123",
      acceptEthicalUse: true,
    });
    expect(reg.sessionToken).toBeTruthy();

    const resolved = await resolveUserFromSessionToken(reg.sessionToken);
    expect(resolved?.email).toBe("alice@sentinel.local");

    // Logout immediately revokes session token
    await revokeSessionToken(reg.sessionToken);
    expect(await resolveUserFromSessionToken(reg.sessionToken)).toBeNull();

    //Enroll and confirm TOTP MFA
    const mfa = await enrollUserTotpMfa(reg.user.id, reg.user.email, {
      password: "AlicePassword123",
    });
    const validOtp = computeTotpCode(mfa.secret);
    await confirmAndEnableTotpMfa(reg.user.id, validOtp);

    // Login without TOTP now fails with MFA_REQUIRED
    await expect(
      loginUserAccount({
        email: "alice@sentinel.local",
        password: "AlicePassword123",
      })
    ).rejects.toThrow(/Multi-factor authentication/i);

    // Login with valid TOTP succeeds
    const mfaLogin = await loginUserAccount({
      email: "alice@sentinel.local",
      password: "AlicePassword123",
      // The confirmation above used the current code, and codes are single-use
      totpCode: computeTotpCode(mfa.secret, Date.now() + 30_000),
    });
    expect(mfaLogin.sessionToken).toBeTruthy();

    // Password reset invalidates prior sessions
    const resetReq = await requestPasswordResetToken("alice@sentinel.local");
    expect(resetReq.localDevResetToken).toBeTruthy();
    await completePasswordReset(resetReq.localDevResetToken!, "NewAlicePass456");

    expect(await resolveUserFromSessionToken(mfaLogin.sessionToken)).toBeNull();

    // Brute-force lockout after 5 wrong password attempts
    for (let i = 0; i < 5; i++) {
      await expect(
        loginUserAccount({
          email: "alice@sentinel.local",
          password: "WrongPassword999",
        })
      ).rejects.toThrow(AuthError);
    }

    await expect(
      loginUserAccount({
        email: "alice@sentinel.local",
        password: "NewAlicePass456",
        totpCode: computeTotpCode(mfa.secret),
      })
    ).rejects.toThrow(/locked/i);
  });

  it("strictly isolates investigations, cases, findings, and exports across tenants via PostgreSQL FORCE RLS and blocks privilege escalation", async () => {
    const { user: userA } = await registerUserAccount({
      email: "user-a@sentinel.local",
      fullName: "Analyst Alpha",
      password: "AlphaPassword123",
      acceptEthicalUse: true,
    });
    const { user: userB } = await registerUserAccount({
      email: "user-b@sentinel.local",
      fullName: "Analyst Bravo",
      password: "BravoPassword123",
      acceptEthicalUse: true,
    });

    // User A creates a case and an investigation
    const caseIdA = await withUserRls(userA.id, async (tx) => {
      const r = await tx.query<{ id: string }>(
        `INSERT INTO public.cases (workspace_id, owner_id, title, description, scope_notes)
         VALUES ($1, $2, 'Private Case Alpha', 'Confidential fraud research', 'Authorized scope')
         RETURNING id`,
        [userA.defaultWorkspaceId, userA.id]
      );
      return r.rows[0].id;
    });

    const invA = await executeUniversalInvestigation({
      userId: userA.id,
      workspaceId: userA.defaultWorkspaceId,
      providerOverrides: [localIdentityProvider],
      input: {
        targetType: "email",
        targetValue: "victim@example.org",
        scopePurpose: "Authorized incident investigation",
        authorizationConfirmed: true,
        caseId: caseIdA,
      },
    });
    expect(invA).not.toBeNull();
    const invIdA = String(invA!.investigation.id);

    // User A can read their own investigation
    const readByA = await getInvestigationDetails(userA.id, invIdA);
    expect(readByA?.findings.length).toBeGreaterThan(0);

    // User B CANNOT read User A's investigation via service or direct SQL under User B's RLS!
    const readByB = await getInvestigationDetails(userB.id, invIdA);
    expect(readByB).toBeNull();

    const directSqlReadByB = await withUserRls(userB.id, async (tx) => {
      const [invs, cases, findings] = await Promise.all([
        tx.query("SELECT id FROM public.investigations WHERE id = $1", [invIdA]),
        tx.query("SELECT id FROM public.cases WHERE id = $1", [caseIdA]),
        tx.query("SELECT id FROM public.findings WHERE investigation_id = $1", [invIdA]),
      ]);
      return {
        invCount: invs.rows.length,
        caseCount: cases.rows.length,
        findingCount: findings.rows.length,
      };
    });
    expect(directSqlReadByB).toEqual({ invCount: 0, caseCount: 0, findingCount: 0 });

    // User B CANNOT update or delete User A's investigation
    await withUserRls(userB.id, async (tx) => {
      await tx.query("DELETE FROM public.investigations WHERE id = $1", [invIdA]);
    });
    expect(await getInvestigationDetails(userA.id, invIdA)).not.toBeNull();

    // User B CANNOT export User A's investigation report
    await expect(
      exportReportArtifact({
        userId: userB.id,
        userEmail: userB.email,
        workspaceId: userB.defaultWorkspaceId,
        format: "pdf",
        investigationId: invIdA,
      })
    ).rejects.toThrow(/not found or access denied/i);

    // Authenticated client role CANNOT escalate system_role to 'admin'
    await expect(
      withUserRls(userB.id, (tx) =>
        tx.query("UPDATE public.profiles SET system_role = 'admin' WHERE id = $1", [userB.id])
      )
    ).rejects.toThrow(/Privilege escalation denied/i);

    // Hard account deletion removes User A's profile & workspace data cleanly
    await deleteUserAccountHard(userA.id);
    expect(await getInvestigationDetails(userA.id, invIdA)).toBeNull();
  });
});
