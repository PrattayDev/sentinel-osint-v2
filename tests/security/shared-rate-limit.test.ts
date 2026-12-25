import { NextRequest } from "next/server";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import * as db from "@/lib/db";
import { POST as login } from "@/app/api/auth/login/route";
import { RATE_LIMIT_PROFILES } from "@/lib/security/rate-limiter";

type Limiter = typeof import("@/lib/security/rate-limiter");

/** A fresh copy of the module has its own memory, like a separate server instance. The database is shared. */
async function newInstance(): Promise<Limiter> {
  vi.resetModules();
  return import("@/lib/security/rate-limiter");
}

const sql = <T = Record<string, unknown>>(query: string, params?: unknown[]) =>
  db.withServiceRoleDb((tx) => tx.query<T>(query, params)).then((r) => r.rows);

describe("Rate limits shared between server instances", () => {
  beforeEach(async () => {
    await db.resetTestDatabase();
  });
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("counts requests from every instance against one limit", async () => {
    const [a, b] = [await newInstance(), await newInstance()];
    const results = [];
    for (let i = 0; i < 6; i++) {
      results.push(await (i % 2 ? b : a).checkSlidingWindowRateLimit("k", 4, 60_000));
    }
    expect(results.map((r) => r.allowed)).toEqual([true, true, true, true, false, false]);
    expect(results.map((r) => r.remaining)).toEqual([3, 2, 1, 0, 0, 0]);
    expect(results[4].retryAfterSeconds).toBeGreaterThan(50);
    expect(results[4].retryAfterSeconds).toBeLessThanOrEqual(60);
    // A new instance (cold start) does not reset the count, and other buckets are unaffected
    const c = await newInstance();
    expect((await c.checkSlidingWindowRateLimit("k", 4, 60_000)).allowed).toBe(false);
    expect((await c.checkSlidingWindowRateLimit("other", 4, 60_000)).allowed).toBe(true);
  });

  it("allows exactly the limit when instances are hit in parallel", async () => {
    const instances = [await newInstance(), await newInstance(), await newInstance()];
    const results = await Promise.all(
      Array.from({ length: 30 }, (_, i) => instances[i % 3].checkSlidingWindowRateLimit("k", 10, 60_000))
    );
    expect(results.filter((r) => r.allowed)).toHaveLength(10);
  });

  it("slides: a slot frees up when the oldest request leaves the window, and refusals do not extend it", async () => {
    const a = await newInstance();
    for (let i = 0; i < 3; i++) await a.checkSlidingWindowRateLimit("k", 2, 60_000);
    await sql("UPDATE public.rate_limit_buckets SET hits[1] = hits[1] - INTERVAL '61 seconds'");
    const b = await newInstance();
    expect((await b.checkSlidingWindowRateLimit("k", 2, 60_000)).allowed).toBe(true);
    expect((await b.checkSlidingWindowRateLimit("k", 2, 60_000)).allowed).toBe(false);
  });

  it("answers repeated refusals from memory, without a database query", async () => {
    const a = await newInstance();
    await a.checkSlidingWindowRateLimit("k", 1, 60_000);
    expect((await a.checkSlidingWindowRateLimit("k", 1, 60_000)).allowed).toBe(false);
    await sql("DELETE FROM public.rate_limit_buckets");
    expect((await a.checkSlidingWindowRateLimit("k", 1, 60_000)).allowed).toBe(false);
    expect(await sql("SELECT 1 FROM public.rate_limit_buckets")).toHaveLength(0);
  });

  it("still limits each instance when the shared store is unavailable", async () => {
    await sql("DROP TABLE public.rate_limit_buckets");
    const a = await newInstance();
    const allowed = [];
    for (let i = 0; i < 3; i++) allowed.push((await a.checkSlidingWindowRateLimit("k", 2, 60_000)).allowed);
    expect(allowed).toEqual([true, true, false]);
  });

  it("stores no IP addresses or user IDs, blocks client roles, and deletes expired buckets", async () => {
    const a = await newInstance();
    await a.checkSlidingWindowRateLimit("auth:login:203.0.113.9", 5, 60_000);
    expect(JSON.stringify(await sql("SELECT * FROM public.rate_limit_buckets"))).not.toContain("203.0.113.9");
    await expect(
      db.withUserRls("00000000-0000-4000-8000-000000000001", (tx) =>
        tx.query("SELECT * FROM public.rate_limit_buckets")
      )
    ).rejects.toThrow(/permission denied/);

    await a.checkSlidingWindowRateLimit("active", 5, 60_000);
    await sql(
      "UPDATE public.rate_limit_buckets SET expires_at = NOW() - INTERVAL '1 second' WHERE bucket_key <> (SELECT bucket_key FROM public.rate_limit_buckets ORDER BY expires_at DESC LIMIT 1)"
    );
    vi.spyOn(Math, "random").mockReturnValue(0); // Forces the occasional cleanup
    await a.checkSlidingWindowRateLimit("another", 5, 60_000);
    expect(await sql("SELECT 1 FROM public.rate_limit_buckets")).toHaveLength(2);
  });

  it("applies the shared limit to sign-in, per IP address", async () => {
    const attempt = (ip: string) =>
      login(
        new NextRequest("http://localhost/api/auth/login", {
          method: "POST",
          headers: { "x-forwarded-for": ip },
          body: "{}",
        })
      );
    const other = await newInstance();
    const { limit, windowMs } = RATE_LIMIT_PROFILES.authAttempt;
    for (let i = 0; i < limit - 1; i++) {
      await other.checkSlidingWindowRateLimit("auth:login:203.0.113.9", limit, windowMs);
    }
    expect((await attempt("203.0.113.9")).status).toBe(400);
    const blocked = await attempt("203.0.113.9");
    expect(blocked.status).toBe(429);
    expect(Number(blocked.headers.get("Retry-After"))).toBeGreaterThan(0);
    expect((await attempt("203.0.113.10")).status).toBe(400);
  });
});
