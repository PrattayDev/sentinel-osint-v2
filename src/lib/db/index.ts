import fs from "node:fs";
import path from "node:path";
import { PGlite, type Transaction } from "@electric-sql/pglite";
import { getEnv } from "@/lib/config/env";
import { logger } from "@/lib/logger";

export interface SqlExecutor {
  query<T = Record<string, unknown>>(
    sql: string,
    params?: unknown[]
  ): Promise<{ rows: T[]; affectedRows?: number }>;
  exec(sql: string): Promise<void>;
}

declare global {
  // Preserve singleton across Next.js HMR reloads in dev mode
  // eslint-disable-next-line no-var
  var __sentinelPglitePromise: Promise<PGlite> | undefined;
}

const MIGRATION_FILES = ["0001_initial_schema.sql", "0002_rls_policies.sql"];

export async function createInitializedPglite(dataDir?: string): Promise<PGlite> {
  const db = dataDir ? new PGlite(dataDir) : new PGlite();
  await db.waitReady;

  await db.exec(`
    CREATE TABLE IF NOT EXISTS public._sentinel_migrations (
      filename text PRIMARY KEY,
      applied_at timestamptz NOT NULL DEFAULT NOW()
    );
  `);

  const migrationsDir = path.join(process.cwd(), "supabase", "migrations");
  for (const file of MIGRATION_FILES) {
    const existing = await db.query<{ filename: string }>(
      "SELECT filename FROM public._sentinel_migrations WHERE filename = $1",
      [file]
    );
    if (existing.rows.length === 0) {
      const fullPath = path.join(migrationsDir, file);
      const sql = fs.readFileSync(fullPath, "utf8");
      await db.exec(sql);
      await db.query("INSERT INTO public._sentinel_migrations (filename) VALUES ($1)", [file]);
      logger.info("Applied PostgreSQL migration", { file });
    }
  }

  return db;
}

export async function getPgliteInstance(): Promise<PGlite> {
  if (!global.__sentinelPglitePromise) {
    const env = getEnv();
    let targetDir: string | undefined;
    if (env.NODE_ENV === "test" && !env.PGLITE_DATA_DIR) {
      targetDir = undefined; // Ephemeral in-memory PG16 for isolated fast tests
    } else if (process.env.VERCEL === "1" && !env.PGLITE_DATA_DIR) {
      // Vercel serverless functions mount /var/task read-only; use writable /tmp or in-memory fallback
      try {
        const tmpDir = path.join("/tmp", "sentinel-osint-pg");
        fs.mkdirSync(tmpDir, { recursive: true });
        targetDir = tmpDir;
      } catch {
        targetDir = undefined;
      }
    } else {
      targetDir = env.PGLITE_DATA_DIR || path.join(process.cwd(), ".data", "pg");
      fs.mkdirSync(targetDir, { recursive: true });
    }
    global.__sentinelPglitePromise = createInitializedPglite(targetDir);
  }
  return global.__sentinelPglitePromise;
}

export async function resetTestDatabase(): Promise<void> {
  if (global.__sentinelPglitePromise) {
    const prev = await global.__sentinelPglitePromise;
    await prev.close();
    global.__sentinelPglitePromise = undefined;
  }
  await getPgliteInstance();
}

function wrapTx(tx: Transaction): SqlExecutor {
  return {
    query: async <T = Record<string, unknown>>(sql: string, params?: unknown[]) => {
      const res = await tx.query<T>(sql, params);
      return { rows: res.rows, affectedRows: res.affectedRows };
    },
    exec: async (sql: string) => {
      await tx.exec(sql);
    },
  };
}

/**
 * Executes a callback inside an ACID PostgreSQL transaction enforced by
 * PostgreSQL Row Level Security (`SET LOCAL ROLE authenticated` + `auth.uid() = userId`).
 */
export async function withUserRls<R>(
  userId: string,
  fn: (tx: SqlExecutor) => Promise<R>,
  overrideDb?: PGlite
): Promise<R> {
  if (!userId || !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(userId)) {
    throw new Error("Invalid authenticated user UUID for RLS context");
  }
  const db = overrideDb ?? (await getPgliteInstance());
  return db.transaction(async (tx) => {
    await tx.query("SELECT set_config('request.jwt.claim.sub', $1, true)", [userId]);
    await tx.exec("SET LOCAL ROLE authenticated");
    return fn(wrapTx(tx));
  });
}

/**
 * Executes a callback under the unauthenticated `anon` PostgreSQL role.
 * Used in security regression tests to verify anonymous queries cannot read private data.
 */
export async function withAnonRls<R>(
  fn: (tx: SqlExecutor) => Promise<R>,
  overrideDb?: PGlite
): Promise<R> {
  const db = overrideDb ?? (await getPgliteInstance());
  return db.transaction(async (tx) => {
    await tx.query("SELECT set_config('request.jwt.claim.sub', '', true)");
    await tx.exec("SET LOCAL ROLE anon");
    return fn(wrapTx(tx));
  });
}

/**
 * Server-only privileged database executor (equivalent to SUPABASE_SERVICE_ROLE_KEY).
 * Strictly restricted to server-side authentication flows, background job state updates
 * after server-side authorization has already succeeded, and health diagnostics.
 */
export async function withServiceRoleDb<R>(
  fn: (tx: SqlExecutor) => Promise<R>,
  overrideDb?: PGlite
): Promise<R> {
  const db = overrideDb ?? (await getPgliteInstance());
  return db.transaction(async (tx) => {
    return fn(wrapTx(tx));
  });
}
