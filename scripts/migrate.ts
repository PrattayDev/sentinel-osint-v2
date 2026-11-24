import { getPgliteInstance } from "../src/lib/db";
import { logger } from "../src/lib/logger";

async function main() {
  const db = await getPgliteInstance();
  const res = await db.query<{ filename: string; applied_at: string }>(
    "SELECT filename, applied_at FROM public._sentinel_migrations ORDER BY applied_at ASC"
  );
  logger.info("Database migrations verified", {
    count: res.rows.length,
    migrations: res.rows,
  });
  await db.close();
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
