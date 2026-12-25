import fs from "node:fs";
import path from "node:path";
import { PGlite, type Transaction } from "@electric-sql/pglite";
import { Pool, type PoolClient, type QueryResultRow } from "pg";
import { getEnv, getRemotePostgresUrl } from "@/lib/config/env";
import { logger } from "@/lib/logger";

export interface SqlExecutor {
  query<T = Record<string, unknown>>(
    sql: string,
    params?: unknown[]
  ): Promise<{ rows: T[]; affectedRows?: number }>;
  exec(sql: string): Promise<void>;
}

declare global {
  // Preserve singletons across Next.js HMR reloads in dev mode
  // eslint-disable-next-line no-var
  var __sentinelPglitePromise: Promise<PGlite> | undefined;
  // eslint-disable-next-line no-var
  var __sentinelPgPoolPromise: Promise<Pool> | undefined;
}

const MIGRATION_FILES = [
  "0001_initial_schema.sql",
  "0002_rls_policies.sql",
  "0003_cloud_pg_compat.sql",
  "0004_shared_graph_links.sql",
  "0005_mfa_hardening.sql",
  "0006_mfa_recovery_codes.sql",
  "0007_shared_rate_limits.sql",
];

// Not 842910472: earlier versions took that key as a session lock, which a connection
// pooler can leave held indefinitely.
const MIGRATION_LOCK_KEY = 842910473;

async function applyPendingMigrations(executor: SqlExecutor): Promise<void> {
  await executor.exec(`
    CREATE TABLE IF NOT EXISTS public._sentinel_migrations (
      filename text PRIMARY KEY,
      applied_at timestamptz NOT NULL DEFAULT NOW()
    );
  `);

  const migrationsDir = path.join(process.cwd(), "supabase", "migrations");
  for (const file of MIGRATION_FILES) {
    const existing = await executor.query<{ filename: string }>(
      "SELECT filename FROM public._sentinel_migrations WHERE filename = $1",
      [file]
    );
    if (existing.rows.length === 0) {
      const fullPath = path.join(migrationsDir, file);
      const sql = fs.readFileSync(fullPath, "utf8");
      await executor.exec(sql);
      await executor.query(
        "INSERT INTO public._sentinel_migrations (filename) VALUES ($1) ON CONFLICT (filename) DO NOTHING",
        [file]
      );
      logger.info("Applied PostgreSQL migration", { file });
    }
  }
}

async function hasPendingMigrations(executor: SqlExecutor): Promise<boolean> {
  const table = await executor.query<{ found: boolean }>(
    "SELECT to_regclass('public._sentinel_migrations') IS NOT NULL AS found"
  );
  if (!table.rows[0].found) return true;
  const applied = await executor.query<{ filename: string }>(
    "SELECT filename FROM public._sentinel_migrations"
  );
  const names = new Set(applied.rows.map((r) => r.filename));
  return MIGRATION_FILES.some((file) => !names.has(file));
}

/**
 * Applies pending migrations in one transaction. The lock stops instances that start together
 * from racing, and belongs to the transaction, so it is always released with it. A session lock
 * is not safe here: behind a pooler, the unlock can run on a different connection, leaving the
 * lock held and hanging every later start. When nothing is pending, no lock is taken.
 */
export async function migrateRemoteDatabase(executor: SqlExecutor): Promise<void> {
  if (!(await hasPendingMigrations(executor))) return;
  await executor.exec("BEGIN");
  try {
    await executor.exec("SET LOCAL lock_timeout = '20s'");
    await executor.query("SELECT pg_advisory_xact_lock($1)", [MIGRATION_LOCK_KEY]);
    // Skips anything another instance applied while this one waited
    await applyPendingMigrations(executor);
    await executor.exec("COMMIT");
  } catch (err) {
    await executor.exec("ROLLBACK").catch(() => undefined);
    throw err;
  }
}

function wrapPgliteTx(tx: Transaction | PGlite): SqlExecutor {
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

function wrapPgClient(client: PoolClient): SqlExecutor {
  return {
    query: async <T = Record<string, unknown>>(sql: string, params?: unknown[]) => {
      const res = await client.query<T & QueryResultRow>(sql, params);
      return { rows: res.rows, affectedRows: res.rowCount ?? 0 };
    },
    exec: async (sql: string) => {
      await client.query(sql);
    },
  };
}

function isLocalPostgresConnection(connectionString: string): boolean {
  try {
    const parsed = new URL(connectionString);
    const host = parsed.hostname.toLowerCase();
    const sslMode = parsed.searchParams.get("sslmode")?.toLowerCase();
    if (sslMode === "disable") return true;
    return host === "localhost" || host === "127.0.0.1" || host === "::1";
  } catch {
    return false;
  }
}

export async function getRemotePgPool(): Promise<Pool | null> {
  const connectionString = getRemotePostgresUrl();
  if (!connectionString) return null;

  if (!global.__sentinelPgPoolPromise) {
    global.__sentinelPgPoolPromise = (async () => {
      const isLocal = isLocalPostgresConnection(connectionString);
      const pool = new Pool({
        connectionString,
        ssl: isLocal ? false : { rejectUnauthorized: false },
        max: process.env.VERCEL === "1" ? 5 : 10,
        idleTimeoutMillis: 20_000,
        connectionTimeoutMillis: 15_000,
      });

      pool.on("error", (err) => {
        logger.error("Unexpected idle PostgreSQL pool error", { error: err.message });
      });

      const client = await pool.connect();
      try {
        await migrateRemoteDatabase(wrapPgClient(client));
      } catch (err) {
        client.release(true);
        await pool.end().catch(() => undefined);
        throw err;
      }
      client.release();

      return pool;
    })().catch((err) => {
      global.__sentinelPgPoolPromise = undefined;
      throw err;
    });
  }

  return global.__sentinelPgPoolPromise;
}

export async function createInitializedPglite(dataDir?: string): Promise<PGlite> {
  const db = dataDir ? new PGlite(dataDir) : new PGlite();
  await db.waitReady;
  await applyPendingMigrations(wrapPgliteTx(db));
  return db;
}

export async function getPgliteInstance(): Promise<PGlite> {
  if (!global.__sentinelPglitePromise) {
    const env = getEnv();
    let targetDir: string | undefined;
    if (env.NODE_ENV === "test" && !env.PGLITE_DATA_DIR) {
      targetDir = undefined; // Ephemeral in-memory PG16 for isolated fast tests
    } else if (process.env.VERCEL === "1" && !env.PGLITE_DATA_DIR) {
      // Fallback only when DATABASE_URL is not configured on Vercel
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
    global.__sentinelPglitePromise = createInitializedPglite(targetDir).catch((err) => {
      global.__sentinelPglitePromise = undefined;
      throw err;
    });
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

export async function closeDatabaseConnections(): Promise<void> {
  if (global.__sentinelPgPoolPromise) {
    const pool = await global.__sentinelPgPoolPromise;
    await pool.end();
    global.__sentinelPgPoolPromise = undefined;
  }
  if (global.__sentinelPglitePromise) {
    const db = await global.__sentinelPglitePromise;
    await db.close();
    global.__sentinelPglitePromise = undefined;
  }
}

async function runInPgTransaction<R>(
  pool: Pool,
  fn: (tx: SqlExecutor) => Promise<R>
): Promise<R> {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const result = await fn(wrapPgClient(client));
    await client.query("COMMIT");
    return result;
  } catch (err) {
    await client.query("ROLLBACK").catch(() => undefined);
    throw err;
  } finally {
    client.release();
  }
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

  if (!overrideDb) {
    const pool = await getRemotePgPool();
    if (pool) {
      return runInPgTransaction(pool, async (tx) => {
        await tx.query("SELECT set_config('request.jwt.claim.sub', $1, true)", [userId]);
        await tx.exec("SET LOCAL ROLE authenticated");
        return fn(tx);
      });
    }
  }

  const db = overrideDb ?? (await getPgliteInstance());
  return db.transaction(async (tx) => {
    await tx.query("SELECT set_config('request.jwt.claim.sub', $1, true)", [userId]);
    await tx.exec("SET LOCAL ROLE authenticated");
    return fn(wrapPgliteTx(tx));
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
  if (!overrideDb) {
    const pool = await getRemotePgPool();
    if (pool) {
      return runInPgTransaction(pool, async (tx) => {
        await tx.query("SELECT set_config('request.jwt.claim.sub', '', true)");
        await tx.exec("SET LOCAL ROLE anon");
        return fn(tx);
      });
    }
  }

  const db = overrideDb ?? (await getPgliteInstance());
  return db.transaction(async (tx) => {
    await tx.query("SELECT set_config('request.jwt.claim.sub', '', true)");
    await tx.exec("SET LOCAL ROLE anon");
    return fn(wrapPgliteTx(tx));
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
  if (!overrideDb) {
    const pool = await getRemotePgPool();
    if (pool) {
      return runInPgTransaction(pool, fn);
    }
  }

  const db = overrideDb ?? (await getPgliteInstance());
  return db.transaction(async (tx) => {
    return fn(wrapPgliteTx(tx));
  });
}
