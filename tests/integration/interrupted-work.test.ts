import { NextRequest } from "next/server";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { resetTestDatabase, withServiceRoleDb } from "@/lib/db";
import { loginUserAccount, registerUserAccount, requestPasswordResetToken } from "@/lib/auth/session";
import { executeUniversalInvestigation } from "@/lib/engine/orchestrator";
import { localIdentityProvider } from "@/lib/providers/adapters/local-identity";
import { GET as listInvestigations } from "@/app/api/investigations/route";
import { GET as getInvestigation } from "@/app/api/investigations/[id]/route";
import { GET as getDashboard } from "@/app/api/dashboard/route";

const mocks = vi.hoisted(() => ({ sessionToken: undefined as string | undefined }));
vi.mock("next/headers", () => ({
  cookies: async () => ({
    get: () => (mocks.sessionToken ? { value: mocks.sessionToken } : undefined),
  }),
}));

const password = "StrongPassword99!";
const register = (email = "analyst@example.com") =>
  registerUserAccount({ email, fullName: "Test Analyst", password, acceptEthicalUse: true });
type User = Awaited<ReturnType<typeof register>>["user"];

const sql = <T = Record<string, unknown>>(query: string, params?: unknown[]) =>
  withServiceRoleDb((tx) => tx.query<T>(query, params)).then((r) => r.rows);

/** Makes every insert into a table fail, like a database error partway through. */
const breakInserts = (table: string) =>
  withServiceRoleDb((tx) =>
    tx.exec(`
      CREATE FUNCTION public.test_fail() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'simulated outage'; END $$;
      CREATE TRIGGER test_fail BEFORE INSERT ON public.${table} FOR EACH ROW EXECUTE FUNCTION public.test_fail();
    `)
  );
const repairInserts = () => sql("DROP FUNCTION public.test_fail() CASCADE");

const investigate = (user: User) =>
  executeUniversalInvestigation({
    userId: user.id,
    workspaceId: user.defaultWorkspaceId,
    providerOverrides: [localIdentityProvider],
    input: {
      targetType: "domain",
      targetValue: "example.com",
      scopePurpose: "Interruption test",
      authorizationConfirmed: true,
    },
  });

/** Leaves a run as it looks when the server is killed partway through. */
async function interruptedRun(user: User, minutesAgo: number): Promise<string> {
  const id = String((await investigate(user))!.investigation.id);
  for (const [table, column] of [["investigations", "id"], ["investigation_jobs", "investigation_id"]]) {
    await sql(
      `UPDATE public.${table} SET status = 'running', completed_at = NULL,
         started_at = NOW() - $2::int * INTERVAL '1 minute' WHERE ${column} = $1`,
      [id, minutesAgo]
    );
  }
  return id;
}

const statusOf = async (id: string) => {
  const [row] = await sql<{ status: string; job: string; done: boolean; error: string | null }>(
    `SELECT i.status, j.status AS job, i.completed_at IS NOT NULL AS done, j.error_message AS error
     FROM public.investigations i JOIN public.investigation_jobs j ON j.investigation_id = i.id WHERE i.id = $1`,
    [id]
  );
  return row;
};

describe("Interrupted investigations", () => {
  beforeEach(async () => {
    await resetTestDatabase();
    mocks.sessionToken = undefined;
  });

  it("marks a run as failed when saving its results fails", async () => {
    const { user } = await register();
    await breakInserts("findings");
    await expect(investigate(user)).rejects.toThrow("simulated outage");
    const [{ id }] = await sql<{ id: string }>("SELECT id FROM public.investigations");
    expect(await statusOf(id)).toMatchObject({ status: "failed", job: "failed", done: true });
    expect((await statusOf(id)).error).toBeTruthy();
  });

  it("does not turn a cancelled run into a failed one", async () => {
    const { user } = await register();
    await breakInserts("findings");
    await withServiceRoleDb((tx) =>
      tx.exec(`
        CREATE FUNCTION public.test_cancel() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN NEW.status := 'cancelled'; RETURN NEW; END $$;
        CREATE TRIGGER test_cancel BEFORE INSERT ON public.investigations FOR EACH ROW EXECUTE FUNCTION public.test_cancel();
      `)
    );
    await expect(investigate(user)).rejects.toThrow();
    const [row] = await sql<{ status: string }>("SELECT status FROM public.investigations");
    expect(row.status).toBe("cancelled");
  });

  it.each([
    ["list", () => listInvestigations(new NextRequest("http://localhost/api/investigations"))],
    ["dashboard", () => getDashboard()],
    [
      "detail page",
      (id: string) =>
        getInvestigation(new NextRequest(`http://localhost/api/investigations/${id}`), {
          params: Promise.resolve({ id }),
        }),
    ],
  ])("clears a run left behind by a killed server when the %s loads", async (_name, load) => {
    const { user, sessionToken } = await register();
    const { user: other } = await register("other@example.com");
    const stale = await interruptedRun(user, 11);
    const active = await interruptedRun(user, 4);
    const otherStale = await interruptedRun(other, 11);

    mocks.sessionToken = sessionToken;
    const res = await load(stale);
    expect(res.status).toBe(200);
    const body = JSON.stringify(await res.json());
    expect(body).toMatch(/failed/);

    expect(await statusOf(stale)).toMatchObject({ status: "failed", job: "failed", done: true });
    expect(await statusOf(active)).toMatchObject({ status: "running", job: "running", done: false });
    expect(await statusOf(otherStale)).toMatchObject({ status: "running" });
  });
});

describe("Interrupted sign-ups", () => {
  beforeEach(async () => {
    await resetTestDatabase();
  });

  const login = (email = "analyst@example.com") => loginUserAccount({ email, password });

  /** The state an interrupted sign-up left before this fix: a profile and workspace, no password. */
  async function brokenAccount(email = "analyst@example.com") {
    const { user } = await register(email);
    await sql("DELETE FROM public.local_auth_sessions WHERE user_id = $1", [user.id]);
    await sql("DELETE FROM public.local_auth_credentials WHERE user_id = $1", [user.id]);
    await sql("DELETE FROM public.audit_events WHERE actor_id = $1", [user.id]);
    await sql("UPDATE public.profiles SET created_at = NOW() - INTERVAL '1 hour' WHERE id = $1", [user.id]);
    return user;
  }

  it.each(["local_auth_credentials", "local_auth_sessions", "workspaces"])(
    "leaves nothing behind when saving to %s fails, so the email can register again",
    async (table) => {
      await breakInserts(table);
      await expect(register()).rejects.toThrow("simulated outage");
      expect(await sql("SELECT 1 FROM public.profiles")).toHaveLength(0);
      expect(await sql("SELECT 1 FROM public.workspaces")).toHaveLength(0);

      await repairInserts();
      expect((await register()).sessionToken).toBeTruthy();
      expect((await login()).sessionToken).toBeTruthy();
    }
  );

  it("lets an email that was already broken register again", async () => {
    const broken = await brokenAccount();
    await expect(login()).rejects.toMatchObject({ code: "INVALID_CREDENTIALS" });
    expect((await requestPasswordResetToken("analyst@example.com")).localDevResetToken).toBeUndefined();

    const { user } = await register();
    expect(user.id).not.toBe(broken.id);
    expect((await login()).user.id).toBe(user.id);
    expect(await sql("SELECT 1 FROM public.workspaces")).toHaveLength(1);
  });

  it("never hands over an account that is in use or has data", async () => {
    await register("active@example.com");
    await expect(register("active@example.com")).rejects.toMatchObject({ code: "EMAIL_EXISTS" });

    // No password here can also mean the account signs in through Supabase Auth
    const withData = await brokenAccount("data@example.com");
    await sql(
      "INSERT INTO public.cases (workspace_id, owner_id, title) VALUES ($1, $2, 'Private case')",
      [withData.defaultWorkspaceId, withData.id]
    );
    await expect(register("data@example.com")).rejects.toMatchObject({ code: "EMAIL_EXISTS" });

    const used = await brokenAccount("used@example.com");
    await sql(
      "INSERT INTO public.audit_events (actor_id, action, resource_type) VALUES ($1, 'auth.login_success', 'profile')",
      [used.id]
    );
    await expect(register("used@example.com")).rejects.toMatchObject({ code: "EMAIL_EXISTS" });

    const inProgress = await brokenAccount("recent@example.com");
    await sql("UPDATE public.profiles SET created_at = NOW() WHERE id = $1", [inProgress.id]);
    await expect(register("recent@example.com")).rejects.toMatchObject({ code: "EMAIL_EXISTS" });
  });

  it("creates one account when the same email signs up twice at once", async () => {
    const results = await Promise.allSettled([register(), register(), register("Analyst@Example.com")]);
    expect(results.filter((r) => r.status === "fulfilled")).toHaveLength(1);
    for (const r of results) {
      if (r.status === "rejected") expect(r.reason).toMatchObject({ code: "EMAIL_EXISTS", statusCode: 409 });
    }
    expect(await sql("SELECT 1 FROM public.workspaces")).toHaveLength(1);
  });
});
