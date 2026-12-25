import fs from "node:fs";
import { PGlite } from "@electric-sql/pglite";
import { afterEach, describe, expect, it, vi } from "vitest";
import { migrateRemoteDatabase, type SqlExecutor } from "@/lib/db";

/** Records every statement, standing in for a connection to a hosted database. */
function connect(db: PGlite) {
  const statements: string[] = [];
  const executor: SqlExecutor = {
    query: async <T>(sql: string, params?: unknown[]) => {
      statements.push(sql);
      return { rows: (await db.query<T>(sql, params)).rows };
    },
    exec: async (sql) => {
      statements.push(sql);
      await db.exec(sql);
    },
  };
  return { executor, statements };
}

describe("Database migrations at server startup", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("applies all migrations once, then starts without taking any lock", async () => {
    const db = new PGlite();
    const first = connect(db);
    await migrateRemoteDatabase(first.executor);
    const applied = await db.query("SELECT filename FROM public._sentinel_migrations");
    expect(applied.rows).toHaveLength(fs.readdirSync("supabase/migrations").length);

    // A lock left behind by another connection must not be able to block startup
    const second = connect(db);
    await migrateRemoteDatabase(second.executor);
    expect(second.statements.join("\n")).not.toMatch(/lock|BEGIN/i);

    // Session locks can be left behind by connection poolers; transaction locks cannot
    expect(first.statements.join("\n")).toMatch(/pg_advisory_xact_lock/);
    expect(first.statements.join("\n")).not.toMatch(/pg_advisory_lock/);
    await db.close();
  });

  it("rolls back completely when a migration fails, and can be retried", async () => {
    const db = new PGlite();
    const read = fs.readFileSync;
    vi.spyOn(fs, "readFileSync").mockImplementation(((file: string, enc: "utf8") => {
      const sql = read(file, enc);
      return String(file).includes("0005") ? `${sql}\nSELECT broken;` : sql;
    }) as typeof fs.readFileSync);
    await expect(migrateRemoteDatabase(connect(db).executor)).rejects.toThrow(/broken/);
    const tables = await db.query("SELECT 1 FROM pg_tables WHERE schemaname = 'public'");
    expect(tables.rows).toHaveLength(0);

    vi.restoreAllMocks();
    await migrateRemoteDatabase(connect(db).executor);
    await db.close();
  });
});
