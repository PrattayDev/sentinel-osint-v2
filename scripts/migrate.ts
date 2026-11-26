import { closeDatabaseConnections, withServiceRoleDb } from "../src/lib/db";
import { logger } from "../src/lib/logger";

async function main() {
  const rows = await withServiceRoleDb(async (tx) => {
    const res = await tx.query<{ filename: string; applied_at: string }>(
      "SELECT filename, applied_at FROM public._sentinel_migrations ORDER BY applied_at ASC"
    );
    return res.rows;
  });
  logger.info("Database migrations verified", {
    count: rows.length,
    migrations: rows,
  });
  await closeDatabaseConnections();
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
