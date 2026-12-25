import { cookies } from "next/headers";
import { z } from "zod";
import { withServiceRoleDb, withUserRls, type SqlExecutor } from "@/lib/db";
import { createSupabaseServerClient } from "@/lib/db/supabase";
import {
  isSupabaseConfigured,
  isRemotePostgresConfigured,
  isResendConfigured,
  getEnv,
} from "@/lib/config/env";
import { EmailDeliveryError, sendPasswordResetEmail } from "@/lib/email/resend";
import {
  hashPassword,
  verifyPassword,
  generateOpaqueToken,
  sha256Hex,
  encryptServerSecret,
  decryptServerSecret,
} from "@/lib/auth/crypto";
import {
  generateTotpSecret,
  matchTotpStep,
  buildTotpOtpAuthUri,
} from "@/lib/auth/totp";
import { recordAuditEvent } from "@/lib/security/audit";

export const SESSION_COOKIE_NAME = "sentinel_session";
const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000; // 7 days
const MAX_FAILED_LOGINS = 5;
const LOCKOUT_DURATION_MS = 15 * 60 * 1000; // 15 minutes

export interface AuthenticatedUser {
  id: string;
  email: string;
  fullName: string;
  systemRole: "analyst" | "admin";
  mfaEnabled: boolean;
  defaultWorkspaceId: string;
  workspaceRole: "owner" | "admin" | "analyst" | "viewer";
  authBackend: "supabase" | "local_postgres";
}

export class AuthError extends Error {
  public readonly statusCode: number;
  public readonly code: string;
  constructor(message: string, statusCode = 401, code = "UNAUTHORIZED") {
    super(message);
    this.name = "AuthError";
    this.statusCode = statusCode;
    this.code = code;
  }
}

export const registerInputSchema = z.object({
  email: z.string().trim().email("Valid email address is required").max(254),
  fullName: z.string().trim().min(2, "Full name must be at least 2 characters").max(120),
  password: z
    .string()
    .min(10, "Password must be at least 10 characters")
    .max(128)
    .regex(/[A-Z]/, "Password must contain at least one uppercase letter")
    .regex(/[a-z]/, "Password must contain at least one lowercase letter")
    .regex(/[0-9]/, "Password must contain at least one digit"),
  acceptEthicalUse: z.literal(true, {
    errorMap: () => ({
      message: "You must accept the Lawful & Ethical OSINT Responsible-Use terms to register.",
    }),
  }),
});

export const loginInputSchema = z.object({
  email: z.string().trim().email().max(254),
  password: z.string().min(1).max(128),
  totpCode: z.string().trim().max(40).optional(), // authenticator or recovery code
});

async function ensureProfileAndWorkspaceForUser(
  params: { userId?: string; email: string; fullName: string },
  existingTx?: SqlExecutor
): Promise<{ userId: string; workspaceId: string }> {
  const ensure = async (tx: SqlExecutor) => {
    const normalizedEmail = params.email.trim().toLowerCase();
    const existing = await tx.query<{
      id: string;
      default_workspace_id: string | null;
    }>("SELECT id, default_workspace_id FROM public.profiles WHERE email = $1", [
      normalizedEmail,
    ]);

    if (existing.rows.length > 0 && existing.rows[0].default_workspace_id) {
      return {
        userId: existing.rows[0].id,
        workspaceId: existing.rows[0].default_workspace_id,
      };
    }

    const insertedProfile =
      existing.rows.length > 0
        ? existing.rows[0]
        : (
            await tx.query<{ id: string; default_workspace_id: string | null }>(
              `INSERT INTO public.profiles (id, email, full_name, system_role, ethical_use_accepted_at)
               VALUES (COALESCE($1::uuid, gen_random_uuid()), $2, $3, 'analyst', NOW())
               RETURNING id, default_workspace_id`,
              [params.userId ?? null, normalizedEmail, params.fullName]
            )
          ).rows[0];

    const slug = `ws-${insertedProfile.id.slice(0, 8)}-${Date.now().toString(36)}`;
    const wsRes = await tx.query<{ id: string }>(
      `INSERT INTO public.workspaces (name, slug, owner_id, is_personal)
       VALUES ($1, $2, $3, true)
       RETURNING id`,
      [`${params.fullName || normalizedEmail}'s Workspace`, slug, insertedProfile.id]
    );
    const workspaceId = wsRes.rows[0].id;

    await tx.query(
      `INSERT INTO public.workspace_members (workspace_id, user_id, role)
       VALUES ($1, $2, 'owner')
       ON CONFLICT (workspace_id, user_id) DO NOTHING`,
      [workspaceId, insertedProfile.id]
    );

    await tx.query(
      `INSERT INTO public.retention_policies (workspace_id, updated_by)
       VALUES ($1, $2)
       ON CONFLICT (workspace_id) DO NOTHING`,
      [workspaceId, insertedProfile.id]
    );

    await tx.query(
      "UPDATE public.profiles SET default_workspace_id = $1 WHERE id = $2",
      [workspaceId, insertedProfile.id]
    );

    return { userId: insertedProfile.id, workspaceId };
  };
  return existingTx ? ensure(existingTx) : withServiceRoleDb(ensure);
}

/**
 * Sign-up used to save the profile before the password, so an interruption left a profile that
 * could neither sign in nor register again. This removes such a leftover. An account without a
 * password may also belong to Supabase Auth, so anything ever used or holding data is kept.
 */
async function removeInterruptedSignup(tx: SqlExecutor, email: string): Promise<void> {
  await tx.query(
    `DELETE FROM public.profiles p
     WHERE p.email = $1
       AND p.created_at < NOW() - INTERVAL '1 minute'
       AND NOT EXISTS (SELECT 1 FROM public.local_auth_credentials c WHERE c.user_id = p.id)
       AND NOT EXISTS (SELECT 1 FROM public.audit_events a WHERE a.actor_id = p.id)
       AND NOT EXISTS (SELECT 1 FROM public.investigations i WHERE i.created_by = p.id)
       AND NOT EXISTS (SELECT 1 FROM public.cases k WHERE k.owner_id = p.id)`,
    [email]
  );
}

function emailExistsError(): AuthError {
  return new AuthError("An account with this email address already exists.", 409, "EMAIL_EXISTS");
}

function assertPersistentAuthDatabase(): void {
  if (
    process.env.VERCEL === "1" &&
    !isRemotePostgresConfigured() &&
    !isSupabaseConfigured()
  ) {
    throw new AuthError(
      "A persistent cloud PostgreSQL database (DATABASE_URL) must be connected in Vercel before accounts and sessions can persist across serverless functions.",
      503,
      "DATABASE_NOT_PERSISTENT"
    );
  }
}

export async function registerUserAccount(
  rawInput: unknown,
  meta?: { ipAddress?: string; userAgent?: string }
): Promise<{ user: AuthenticatedUser; sessionToken?: string }> {
  assertPersistentAuthDatabase();
  const input = registerInputSchema.parse(rawInput);
  const normalizedEmail = input.email.toLowerCase();

  if (isSupabaseConfigured()) {
    const supabase = await createSupabaseServerClient();
    if (!supabase) throw new AuthError("Supabase client unavailable", 500);
    const { data, error } = await supabase.auth.signUp({
      email: normalizedEmail,
      password: input.password,
      options: {
        data: {
          full_name: input.fullName,
          ethical_use_accepted: true,
        },
      },
    });
    if (error || !data.user) {
      throw new AuthError(error?.message || "Registration failed", 400, "SIGNUP_FAILED");
    }
    const { userId, workspaceId } = await ensureProfileAndWorkspaceForUser({
      userId: data.user.id,
      email: normalizedEmail,
      fullName: input.fullName,
    });
    await recordAuditEvent({
      workspaceId,
      actorId: userId,
      action: "auth.register",
      resourceType: "profile",
      resourceId: userId,
      ipAddress: meta?.ipAddress,
    });
    return {
      user: {
        id: userId,
        email: normalizedEmail,
        fullName: input.fullName,
        systemRole: "analyst",
        mfaEnabled: false,
        defaultWorkspaceId: workspaceId,
        workspaceRole: "owner",
        authBackend: "supabase",
      },
    };
  }

  // Local PostgreSQL Auth Mode
  const existingCheck = await withServiceRoleDb(async (tx) => {
    await removeInterruptedSignup(tx, normalizedEmail);
    return tx.query<{ id: string }>("SELECT id FROM public.profiles WHERE email = $1", [
      normalizedEmail,
    ]);
  });
  if (existingCheck.rows.length > 0) throw emailExistsError();

  const { hash, salt } = await hashPassword(input.password);
  const rawToken = generateOpaqueToken(32);
  const tokenHash = sha256Hex(rawToken);
  const expiresAt = new Date(Date.now() + SESSION_TTL_MS);

  // One transaction, so an interruption cannot leave an account without a password
  const { userId, workspaceId } = await withServiceRoleDb(async (tx) => {
    const account = await ensureProfileAndWorkspaceForUser(
      { email: normalizedEmail, fullName: input.fullName },
      tx
    );
    await tx.query(
      `INSERT INTO public.local_auth_credentials (user_id, password_hash, password_salt)
       VALUES ($1, $2, $3)`,
      [account.userId, hash, salt]
    );
    await tx.query(
      `INSERT INTO public.local_auth_sessions
        (user_id, token_hash, mfa_verified, ip_address, user_agent, expires_at)
       VALUES ($1, $2, true, $3, $4, $5)`,
      [
        account.userId,
        tokenHash,
        meta?.ipAddress ?? null,
        meta?.userAgent ?? null,
        expiresAt.toISOString(),
      ]
    );
    return account;
  }).catch((err: unknown) => {
    // Unique violation: the same email signed up at the same moment
    if ((err as { code?: string }).code === "23505") throw emailExistsError();
    throw err;
  });

  await recordAuditEvent({
    workspaceId,
    actorId: userId,
    action: "auth.register",
    resourceType: "profile",
    resourceId: userId,
    ipAddress: meta?.ipAddress,
  });

  return {
    sessionToken: rawToken,
    user: {
      id: userId,
      email: normalizedEmail,
      fullName: input.fullName,
      systemRole: "analyst",
      mfaEnabled: false,
      defaultWorkspaceId: workspaceId,
      workspaceRole: "owner",
      authBackend: "local_postgres",
    },
  };
}

/** Counts a wrong password or MFA code, locking the account at the limit. */
async function recordFailedAttempt(
  tx: SqlExecutor,
  userId: string
): Promise<{ attempts: number; locked: boolean }> {
  // Computed in SQL so parallel guesses cannot overwrite each other's count.
  // A lockout that already ended starts a new count.
  const res = await tx.query<{ failed_login_attempts: number; locked: boolean }>(
    `UPDATE public.local_auth_credentials c
     SET failed_login_attempts = n.attempts,
         locked_until = CASE WHEN n.attempts >= $2::int
           THEN NOW() + ($3::int * INTERVAL '1 millisecond') END,
         updated_at = NOW()
     FROM (
       SELECT user_id,
              CASE WHEN locked_until <= NOW() THEN 1 ELSE failed_login_attempts + 1 END AS attempts
       FROM public.local_auth_credentials WHERE user_id = $1 FOR UPDATE
     ) n
     WHERE c.user_id = n.user_id
     RETURNING c.failed_login_attempts, (c.locked_until IS NOT NULL) AS locked`,
    [userId, MAX_FAILED_LOGINS, LOCKOUT_DURATION_MS]
  );
  const row = res.rows[0];
  return { attempts: row?.failed_login_attempts ?? 0, locked: Boolean(row?.locked) };
}

const RECOVERY_CODE_COUNT = 10;

/** Accepts any case, spacing or dashes, and 0/1 misread for O/I (codes never contain digits 0 or 1). Returns null if the input is not shaped like a recovery code. */
function hashRecoveryCode(input: string): string | null {
  const normalized = input
    .replace(/[\s-]/g, "")
    .toUpperCase()
    .replace(/0/g, "O")
    .replace(/1/g, "I");
  return /^[A-Z2-7]{16}$/.test(normalized) ? sha256Hex(normalized) : null;
}

/** Replaces all of a user's recovery codes. The plain codes are only ever returned here. */
async function issueRecoveryCodes(tx: SqlExecutor, userId: string): Promise<string[]> {
  // 80 random bits each, so a plain hash is enough: they cannot be guessed offline
  const codes = Array.from({ length: RECOVERY_CODE_COUNT }, () =>
    generateTotpSecret(10).match(/.{4}/g)!.join("-")
  );
  await tx.query("DELETE FROM public.local_auth_recovery_codes WHERE user_id = $1", [userId]);
  await tx.query(
    `INSERT INTO public.local_auth_recovery_codes (user_id, code_hash)
     SELECT $1::uuid, unnest($2::text[])`,
    [userId, codes.map(hashRecoveryCode)]
  );
  return codes;
}

export async function countRemainingRecoveryCodes(userId: string): Promise<number> {
  return withServiceRoleDb(async (tx) => {
    const res = await tx.query<{ n: number }>(
      "SELECT COUNT(*)::int AS n FROM public.local_auth_recovery_codes WHERE user_id = $1",
      [userId]
    );
    return res.rows[0].n;
  });
}

type FactorCheck =
  | { outcome: "ok"; usedRecoveryCode: boolean }
  | { outcome: "locked" | "mfa_required" | "not_available" }
  | { outcome: "invalid_password" | "invalid_mfa"; attempts: number; locked: boolean };

/**
 * Checks a password and/or MFA code (authenticator or recovery) under a row lock, so parallel guesses are counted one by one
 * and an accepted code cannot be reused. Returns failures instead of throwing, because throwing
 * would roll back the failure count. `onSuccess` runs in the same transaction.
 */
async function checkAuthFactors(
  userId: string,
  input: { password?: string; totpCode?: string },
  onSuccess?: (tx: SqlExecutor) => Promise<void>
): Promise<FactorCheck> {
  return withServiceRoleDb(async (tx): Promise<FactorCheck> => {
    const res = await tx.query<{
      password_hash: string;
      password_salt: string;
      totp_secret_encrypted: string | null;
      totp_last_used_step: number | null;
      is_locked: boolean;
      mfa_enabled: boolean;
    }>(
      `SELECT c.password_hash, c.password_salt, c.totp_secret_encrypted, c.totp_last_used_step,
              COALESCE(c.locked_until > NOW(), false) AS is_locked, p.mfa_enabled
       FROM public.local_auth_credentials c
       JOIN public.profiles p ON p.id = c.user_id
       WHERE c.user_id = $1
       FOR UPDATE OF c`,
      [userId]
    );
    const row = res.rows[0];
    if (!row) return { outcome: "not_available" };
    if (row.is_locked) return { outcome: "locked" };

    if (
      input.password !== undefined &&
      !(await verifyPassword(input.password, row.password_hash, row.password_salt))
    ) {
      return { outcome: "invalid_password", ...(await recordFailedAttempt(tx, userId)) };
    }

    const recoveryHash = input.totpCode ? hashRecoveryCode(input.totpCode) : null;
    let usedRecoveryCode = false;
    if (row.mfa_enabled && row.totp_secret_encrypted) {
      if (!input.totpCode) return { outcome: "mfa_required" };
      if (recoveryHash) {
        const used = await tx.query(
          "DELETE FROM public.local_auth_recovery_codes WHERE user_id = $1 AND code_hash = $2 RETURNING user_id",
          [userId, recoveryHash]
        );
        usedRecoveryCode = used.rows.length > 0;
      }
    }
    if (row.mfa_enabled && row.totp_secret_encrypted && !usedRecoveryCode) {
      const step = matchTotpStep(decryptServerSecret(row.totp_secret_encrypted), input.totpCode ?? "");
      if (step === null || (row.totp_last_used_step !== null && step <= row.totp_last_used_step)) {
        return { outcome: "invalid_mfa", ...(await recordFailedAttempt(tx, userId)) };
      }
      await tx.query(
        "UPDATE public.local_auth_credentials SET totp_last_used_step = $1 WHERE user_id = $2",
        [step, userId]
      );
    }

    await tx.query(
      `UPDATE public.local_auth_credentials
       SET failed_login_attempts = 0, locked_until = NULL, updated_at = NOW()
       WHERE user_id = $1`,
      [userId]
    );
    await onSuccess?.(tx);
    return { outcome: "ok", usedRecoveryCode };
  });
}

async function recordRecoveryCodeUse(userId: string, ipAddress?: string): Promise<void> {
  await recordAuditEvent({
    actorId: userId,
    action: "auth.recovery_code_used",
    resourceType: "profile",
    resourceId: userId,
    ipAddress,
  });
}

function accountLockedError(): AuthError {
  return new AuthError(
    "Account temporarily locked due to repeated failed login attempts. Try again later.",
    429,
    "ACCOUNT_LOCKED"
  );
}

export async function loginUserAccount(
  rawInput: unknown,
  meta?: { ipAddress?: string; userAgent?: string }
): Promise<{ user: AuthenticatedUser; sessionToken?: string }> {
  assertPersistentAuthDatabase();
  const input = loginInputSchema.parse(rawInput);
  const normalizedEmail = input.email.toLowerCase();

  if (isSupabaseConfigured()) {
    const supabase = await createSupabaseServerClient();
    if (!supabase) throw new AuthError("Supabase client unavailable", 500);
    const { data, error } = await supabase.auth.signInWithPassword({
      email: normalizedEmail,
      password: input.password,
    });
    if (error || !data.user) {
      await recordAuditEvent({
        action: "auth.login_failed",
        resourceType: "profile",
        ipAddress: meta?.ipAddress,
        metadata: { email: normalizedEmail },
      });
      throw new AuthError("Invalid email or password", 401, "INVALID_CREDENTIALS");
    }
    const { userId, workspaceId } = await ensureProfileAndWorkspaceForUser({
      userId: data.user.id,
      email: normalizedEmail,
      fullName: String(data.user.user_metadata?.full_name || normalizedEmail),
    });
    await recordAuditEvent({
      workspaceId,
      actorId: userId,
      action: "auth.login_success",
      resourceType: "profile",
      resourceId: userId,
      ipAddress: meta?.ipAddress,
    });
    return {
      user: {
        id: userId,
        email: normalizedEmail,
        fullName: String(data.user.user_metadata?.full_name || normalizedEmail),
        systemRole: "analyst",
        mfaEnabled: false,
        defaultWorkspaceId: workspaceId,
        workspaceRole: "owner",
        authBackend: "supabase",
      },
    };
  }

  // Local PostgreSQL Auth Mode
  const accountData = await withServiceRoleDb(async (tx) => {
    const res = await tx.query<{
      id: string;
      email: string;
      full_name: string;
      system_role: "analyst" | "admin";
      mfa_enabled: boolean;
      default_workspace_id: string;
      ws_role: "owner" | "admin" | "analyst" | "viewer" | null;
      password_hash: string;
      password_salt: string;
      totp_secret_encrypted: string | null;
      locked_until: string | null;
    }>(
      `SELECT p.id, p.email, p.full_name, p.system_role, p.mfa_enabled, p.default_workspace_id,
              wm.role AS ws_role,
              c.password_hash, c.password_salt, c.totp_secret_encrypted, c.locked_until
       FROM public.profiles p
       JOIN public.local_auth_credentials c ON c.user_id = p.id
       LEFT JOIN public.workspace_members wm
         ON wm.workspace_id = p.default_workspace_id AND wm.user_id = p.id
       WHERE p.email = $1`,
      [normalizedEmail]
    );
    return res.rows[0] ?? null;
  });

  if (!accountData) {
    // Perform dummy scrypt calculation to equalize timing against user enumeration
    await hashPassword(input.password);
    await recordAuditEvent({
      action: "auth.login_failed",
      resourceType: "profile",
      ipAddress: meta?.ipAddress,
      metadata: { reason: "unknown_email" },
    });
    throw new AuthError("Invalid email or password.", 401, "INVALID_CREDENTIALS");
  }

  const lockoutExpired =
    accountData.locked_until !== null &&
    new Date(accountData.locked_until).getTime() <= Date.now();

  if (accountData.locked_until && !lockoutExpired) {
    throw accountLockedError();
  }

  const validPwd = await verifyPassword(
    input.password,
    accountData.password_hash,
    accountData.password_salt
  );

  if (!validPwd) {
    const failure = await withServiceRoleDb((tx) => recordFailedAttempt(tx, accountData.id));

    await recordAuditEvent({
      workspaceId: accountData.default_workspace_id,
      actorId: accountData.id,
      action: "auth.login_failed",
      resourceType: "profile",
      resourceId: accountData.id,
      ipAddress: meta?.ipAddress,
      metadata: { attempts: failure.attempts, locked: failure.locked },
    });

    throw new AuthError("Invalid email or password.", 401, "INVALID_CREDENTIALS");
  }

  if (accountData.mfa_enabled && accountData.totp_secret_encrypted) {
    if (!input.totpCode) {
      throw new AuthError(
        "Multi-factor authentication code is required for this account.",
        401,
        "MFA_REQUIRED"
      );
    }
    const check = await checkAuthFactors(accountData.id, { totpCode: input.totpCode });
    if (check.outcome === "locked") throw accountLockedError();
    if (check.outcome !== "ok") {
      await recordAuditEvent({
        workspaceId: accountData.default_workspace_id,
        actorId: accountData.id,
        action: "auth.mfa_failed",
        resourceType: "profile",
        resourceId: accountData.id,
        ipAddress: meta?.ipAddress,
        metadata: "attempts" in check ? { attempts: check.attempts, locked: check.locked } : {},
      });
      throw new AuthError(
        "Invalid or already used two-factor authentication code. Wait for a new code and try again.",
        401,
        "INVALID_MFA"
      );
    }
    if (check.usedRecoveryCode) await recordRecoveryCodeUse(accountData.id, meta?.ipAddress);
  }

  const rawToken = generateOpaqueToken(32);
  const tokenHash = sha256Hex(rawToken);
  const expiresAt = new Date(Date.now() + SESSION_TTL_MS);

  await withServiceRoleDb(async (tx) => {
    await tx.query(
      `UPDATE public.local_auth_credentials
       SET failed_login_attempts = 0, locked_until = NULL, updated_at = NOW()
       WHERE user_id = $1`,
      [accountData.id]
    );
    await tx.query(
      `INSERT INTO public.local_auth_sessions
        (user_id, token_hash, mfa_verified, ip_address, user_agent, expires_at)
       VALUES ($1, $2, true, $3, $4, $5)`,
      [
        accountData.id,
        tokenHash,
        meta?.ipAddress ?? null,
        meta?.userAgent ?? null,
        expiresAt.toISOString(),
      ]
    );
  });

  await recordAuditEvent({
    workspaceId: accountData.default_workspace_id,
    actorId: accountData.id,
    action: "auth.login_success",
    resourceType: "profile",
    resourceId: accountData.id,
    ipAddress: meta?.ipAddress,
  });

  return {
    sessionToken: rawToken,
    user: {
      id: accountData.id,
      email: accountData.email,
      fullName: accountData.full_name,
      systemRole: accountData.system_role,
      mfaEnabled: accountData.mfa_enabled,
      defaultWorkspaceId: accountData.default_workspace_id,
      workspaceRole: accountData.ws_role ?? "analyst",
      authBackend: "local_postgres",
    },
  };
}

export async function resolveUserFromSessionToken(
  rawToken?: string | null
): Promise<AuthenticatedUser | null> {
  if (!rawToken) return null;
  const tokenHash = sha256Hex(rawToken);

  return withServiceRoleDb(async (tx) => {
    const res = await tx.query<{
      user_id: string;
      email: string;
      full_name: string;
      system_role: "analyst" | "admin";
      mfa_enabled: boolean;
      default_workspace_id: string;
      ws_role: "owner" | "admin" | "analyst" | "viewer" | null;
    }>(
      `SELECT s.user_id, p.email, p.full_name, p.system_role, p.mfa_enabled, p.default_workspace_id,
              wm.role AS ws_role
       FROM public.local_auth_sessions s
       JOIN public.profiles p ON p.id = s.user_id
       LEFT JOIN public.workspace_members wm
         ON wm.workspace_id = p.default_workspace_id AND wm.user_id = p.id
       WHERE s.token_hash = $1
         AND s.revoked_at IS NULL
         AND s.expires_at > NOW()`,
      [tokenHash]
    );

    if (res.rows.length === 0) return null;
    const row = res.rows[0];
    return {
      id: row.user_id,
      email: row.email,
      fullName: row.full_name,
      systemRole: row.system_role,
      mfaEnabled: row.mfa_enabled,
      defaultWorkspaceId: row.default_workspace_id,
      workspaceRole: row.ws_role ?? "analyst",
      authBackend: "local_postgres",
    };
  });
}

export async function getOptionalServerSession(): Promise<AuthenticatedUser | null> {
  if (isSupabaseConfigured()) {
    const supabase = await createSupabaseServerClient();
    if (!supabase) return null;
    const { data } = await supabase.auth.getUser();
    if (!data.user || !data.user.email) return null;
    const { userId, workspaceId } = await ensureProfileAndWorkspaceForUser({
      userId: data.user.id,
      email: data.user.email,
      fullName: String(data.user.user_metadata?.full_name || data.user.email),
    });
    const profileMeta = await withServiceRoleDb(async (tx) => {
      const r = await tx.query<{
        full_name: string;
        system_role: "analyst" | "admin";
        mfa_enabled: boolean;
        ws_role: "owner" | "admin" | "analyst" | "viewer" | null;
      }>(
        `SELECT p.full_name, p.system_role, p.mfa_enabled, wm.role AS ws_role
         FROM public.profiles p
         LEFT JOIN public.workspace_members wm
           ON wm.workspace_id = $2 AND wm.user_id = p.id
         WHERE p.id = $1`,
        [userId, workspaceId]
      );
      return r.rows[0] ?? null;
    });
    return {
      id: userId,
      email: data.user.email,
      fullName: profileMeta?.full_name || String(data.user.user_metadata?.full_name || data.user.email),
      systemRole: profileMeta?.system_role ?? "analyst",
      mfaEnabled: Boolean(profileMeta?.mfa_enabled),
      defaultWorkspaceId: workspaceId,
      workspaceRole: profileMeta?.ws_role ?? "analyst",
      authBackend: "supabase",
    };
  }

  const cookieStore = await cookies();
  const rawToken = cookieStore.get(SESSION_COOKIE_NAME)?.value;
  return resolveUserFromSessionToken(rawToken);
}

export async function requireServerSession(): Promise<AuthenticatedUser> {
  const user = await getOptionalServerSession();
  if (!user) {
    throw new AuthError("Authentication required.", 401, "UNAUTHENTICATED");
  }
  return user;
}

export async function revokeSessionToken(rawToken?: string | null): Promise<void> {
  if (isSupabaseConfigured()) {
    const supabase = await createSupabaseServerClient();
    if (supabase) await supabase.auth.signOut();
    return;
  }
  if (!rawToken) return;
  const tokenHash = sha256Hex(rawToken);
  await withServiceRoleDb(async (tx) => {
    await tx.query(
      "UPDATE public.local_auth_sessions SET revoked_at = NOW() WHERE token_hash = $1",
      [tokenHash]
    );
  });
}

export async function setSessionCookieOnResponse(rawToken: string): Promise<void> {
  const env = getEnv();
  const cookieStore = await cookies();
  cookieStore.set(SESSION_COOKIE_NAME, rawToken, {
    httpOnly: true,
    sameSite: "lax",
    secure: env.NODE_ENV === "production" && env.NEXT_PUBLIC_APP_URL.startsWith("https://"),
    path: "/",
    maxAge: Math.floor(SESSION_TTL_MS / 1000),
  });
}

export async function clearSessionCookieOnResponse(): Promise<void> {
  const cookieStore = await cookies();
  cookieStore.delete(SESSION_COOKIE_NAME);
}

/**
 * Local-auth resets that send email run after the response, so neither its content nor its
 * timing reveals whether an account exists. Supabase must run inline because it sets cookies;
 * dev mode without email must run inline because it returns the token.
 */
export function shouldDeferPasswordReset(): boolean {
  assertPersistentAuthDatabase();
  return !isSupabaseConfigured() && isResendConfigured();
}

export async function requestPasswordResetToken(email: string): Promise<{
  issued: boolean;
  emailSent?: boolean;
  localDevResetToken?: string;
}> {
  assertPersistentAuthDatabase();
  const normalized = email.trim().toLowerCase();
  if (isSupabaseConfigured()) {
    const supabase = await createSupabaseServerClient();
    if (supabase) {
      await supabase.auth.resetPasswordForEmail(normalized);
    }
    return { issued: true, emailSent: true };
  }

  const env = getEnv();
  const resendReady = isResendConfigured();
  if (env.NODE_ENV === "production" && !resendReady) {
    throw new AuthError(
      "Password reset email delivery is not configured yet (RESEND_API_KEY is missing in server environment variables).",
      503,
      "EMAIL_NOT_CONFIGURED"
    );
  }

  const rawResetToken = generateOpaqueToken(24);
  const resetHash = sha256Hex(rawResetToken);
  const expiresAt = new Date(Date.now() + 30 * 60 * 1000).toISOString();

  const updated = await withServiceRoleDb(async (tx) => {
    const userRes = await tx.query<{ id: string }>(
      `SELECT p.id FROM public.profiles p
       JOIN public.local_auth_credentials c ON c.user_id = p.id
       WHERE p.email = $1`,
      [normalized]
    );
    if (userRes.rows.length === 0) return false;
    await tx.query(
      `UPDATE public.local_auth_credentials
       SET reset_token_hash = $1, reset_expires_at = $2, updated_at = NOW()
       WHERE user_id = $3`,
      [resetHash, expiresAt, userRes.rows[0].id]
    );
    return true;
  });

  if (updated && resendReady) {
    try {
      await sendPasswordResetEmail({
        to: normalized,
        resetToken: rawResetToken,
        expiresMinutes: 30,
      });
    } catch (err) {
      if (err instanceof EmailDeliveryError) {
        throw new AuthError(err.message, err.statusCode, "EMAIL_DELIVERY_FAILED");
      }
      throw new AuthError("Failed to deliver password reset email.", 502, "EMAIL_DELIVERY_FAILED");
    }
    return { issued: true, emailSent: true };
  }

  return {
    issued: true,
    emailSent: false,
    // Only returned in test/dev when email delivery is not configured; never exposed in production
    ...(updated && env.NODE_ENV !== "production" ? { localDevResetToken: rawResetToken } : {}),
  };
}

export async function completePasswordReset(
  rawResetToken: string,
  newPassword: string
): Promise<void> {
  const pwdCheck = registerInputSchema.shape.password.parse(newPassword);
  const tokenHash = sha256Hex(rawResetToken.trim());
  const { hash, salt } = await hashPassword(pwdCheck);

  await withServiceRoleDb(async (tx) => {
    const res = await tx.query<{ user_id: string }>(
      `SELECT user_id FROM public.local_auth_credentials
       WHERE reset_token_hash = $1 AND reset_expires_at > NOW()`,
      [tokenHash]
    );
    if (res.rows.length === 0) {
      throw new AuthError("Invalid or expired password reset token.", 400, "INVALID_RESET_TOKEN");
    }
    const userId = res.rows[0].user_id;
    // With MFA on, keep the failure count and lockout. Otherwise someone with access to the
    // inbox could guess codes without limit by resetting the password between attempts.
    await tx.query(
      `UPDATE public.local_auth_credentials c
       SET password_hash = $1, password_salt = $2, reset_token_hash = NULL,
           reset_expires_at = NULL, pending_totp_secret_encrypted = NULL,
           failed_login_attempts = CASE WHEN p.mfa_enabled THEN c.failed_login_attempts ELSE 0 END,
           locked_until = CASE WHEN p.mfa_enabled THEN c.locked_until END,
           updated_at = NOW()
       FROM public.profiles p
       WHERE c.user_id = $3 AND p.id = c.user_id`,
      [hash, salt, userId]
    );
    // Invalidate all existing sessions on password reset
    await tx.query(
      "UPDATE public.local_auth_sessions SET revoked_at = NOW() WHERE user_id = $1 AND revoked_at IS NULL",
      [userId]
    );
    await recordAuditEvent(
      {
        actorId: userId,
        action: "auth.password_reset_completed",
        resourceType: "profile",
        resourceId: userId,
      },
      tx
    );
  });
}

export const mfaChangeSchema = z.object({
  password: z.string().min(1).max(128),
  /** Authenticator or recovery code. Required when MFA is on. */
  currentCode: z.string().trim().max(40).optional(),
});
export type MfaChangeInput = z.infer<typeof mfaChangeSchema>;

/**
 * Runs an MFA change only after checking the password, plus an authenticator or recovery code
 * when MFA is on. A session alone is never enough to change MFA.
 */
async function withMfaChangeAllowed(
  userId: string,
  input: MfaChangeInput,
  meta: { ipAddress?: string } | undefined,
  change: (tx: SqlExecutor) => Promise<void>
): Promise<void> {
  const check = await checkAuthFactors(
    userId,
    { password: input.password, totpCode: input.currentCode },
    change
  );

  if (check.outcome === "invalid_password" || check.outcome === "invalid_mfa") {
    await recordAuditEvent({
      actorId: userId,
      action: "auth.mfa_change_denied",
      resourceType: "profile",
      resourceId: userId,
      ipAddress: meta?.ipAddress,
      metadata: { reason: check.outcome, attempts: check.attempts, locked: check.locked },
    });
  }
  switch (check.outcome) {
    case "ok":
      if (check.usedRecoveryCode) await recordRecoveryCodeUse(userId, meta?.ipAddress);
      return;
    case "locked":
      throw accountLockedError();
    case "invalid_password":
      throw new AuthError("Incorrect password.", 403, "INVALID_PASSWORD");
    case "mfa_required":
      throw new AuthError(
        "Enter a code from your authenticator, or a recovery code, to change MFA.",
        403,
        "MFA_REQUIRED"
      );
    case "invalid_mfa":
      throw new AuthError(
        "Invalid or already used code. Wait for a new authenticator code, or use another recovery code.",
        403,
        "INVALID_MFA"
      );
    case "not_available":
      throw new AuthError("MFA is not available for this account.", 400, "MFA_NOT_AVAILABLE");
  }
}

async function assertMfaEnabled(tx: SqlExecutor, userId: string): Promise<void> {
  const res = await tx.query<{ mfa_enabled: boolean }>(
    "SELECT mfa_enabled FROM public.profiles WHERE id = $1",
    [userId]
  );
  if (!res.rows[0]?.mfa_enabled) {
    throw new AuthError("MFA is not turned on for this account.", 400, "MFA_NOT_ENABLED");
  }
}

/** Turns MFA off and removes the authenticator and all recovery codes. */
export async function disableTotpMfa(
  userId: string,
  input: MfaChangeInput,
  meta?: { ipAddress?: string }
): Promise<void> {
  await withMfaChangeAllowed(userId, input, meta, async (tx) => {
    await assertMfaEnabled(tx, userId);
    await tx.query("UPDATE public.profiles SET mfa_enabled = false WHERE id = $1", [userId]);
    await tx.query(
      `UPDATE public.local_auth_credentials
       SET totp_secret_encrypted = NULL, pending_totp_secret_encrypted = NULL,
           totp_last_used_step = NULL, updated_at = NOW()
       WHERE user_id = $1`,
      [userId]
    );
    await tx.query("DELETE FROM public.local_auth_recovery_codes WHERE user_id = $1", [userId]);
  });
  await recordAuditEvent({
    actorId: userId,
    action: "auth.mfa_disabled",
    resourceType: "profile",
    resourceId: userId,
    ipAddress: meta?.ipAddress,
  });
}

/** Replaces all recovery codes with a new set. */
export async function regenerateRecoveryCodes(
  userId: string,
  input: MfaChangeInput,
  meta?: { ipAddress?: string }
): Promise<string[]> {
  let codes: string[] = [];
  await withMfaChangeAllowed(userId, input, meta, async (tx) => {
    await assertMfaEnabled(tx, userId);
    codes = await issueRecoveryCodes(tx, userId);
  });
  await recordAuditEvent({
    actorId: userId,
    action: "auth.recovery_codes_regenerated",
    resourceType: "profile",
    resourceId: userId,
    ipAddress: meta?.ipAddress,
  });
  return codes;
}

/**
 * Starts enrolling (or replacing) an authenticator. The active secret and recovery codes are
 * unchanged until the new authenticator is confirmed.
 */
export async function enrollUserTotpMfa(
  userId: string,
  email: string,
  input: MfaChangeInput,
  meta?: { ipAddress?: string }
) {
  const secret = generateTotpSecret(20);
  const encrypted = encryptServerSecret(secret);
  await withMfaChangeAllowed(userId, input, meta, async (tx) => {
    await tx.query(
      "UPDATE public.local_auth_credentials SET pending_totp_secret_encrypted = $1, updated_at = NOW() WHERE user_id = $2",
      [encrypted, userId]
    );
  });

  return {
    secret,
    otpauthUri: buildTotpOtpAuthUri(email, secret),
  };
}

/** Activates the pending authenticator and returns a new set of recovery codes. */
export async function confirmAndEnableTotpMfa(userId: string, code: string): Promise<string[]> {
  return withServiceRoleDb(async (tx) => {
    const res = await tx.query<{ pending_totp_secret_encrypted: string | null }>(
      "SELECT pending_totp_secret_encrypted FROM public.local_auth_credentials WHERE user_id = $1 FOR UPDATE",
      [userId]
    );
    const enc = res.rows[0]?.pending_totp_secret_encrypted;
    if (!enc) {
      throw new AuthError("MFA enrollment not initiated.", 400, "MFA_NOT_INITIATED");
    }
    const step = matchTotpStep(decryptServerSecret(enc), code);
    if (step === null) {
      throw new AuthError("Invalid verification code.", 400, "INVALID_MFA_CODE");
    }
    await tx.query(
      `UPDATE public.local_auth_credentials
       SET totp_secret_encrypted = pending_totp_secret_encrypted, pending_totp_secret_encrypted = NULL,
           totp_last_used_step = $1, updated_at = NOW()
       WHERE user_id = $2`,
      [step, userId]
    );
    await tx.query("UPDATE public.profiles SET mfa_enabled = true WHERE id = $1", [userId]);
    const recoveryCodes = await issueRecoveryCodes(tx, userId);
    await recordAuditEvent(
      {
        actorId: userId,
        action: "auth.mfa_enabled",
        resourceType: "profile",
        resourceId: userId,
      },
      tx
    );
    return recoveryCodes;
  });
}

export async function deleteUserAccountHard(userId: string): Promise<void> {
  await recordAuditEvent({
    actorId: null,
    action: "auth.account_hard_deleted",
    resourceType: "profile",
    resourceId: userId,
  });

  await withUserRls(userId, async (tx) => {
    await tx.query("DELETE FROM public.profiles WHERE id = $1", [userId]);
  });
}
