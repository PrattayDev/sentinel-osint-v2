/**
 * Sentinel OSINT — Standalone Background Worker
 *
 * Deployable separately from Vercel serverless routes for long-running queued
 * investigations and automated data-retention hard-deletion sweeps.
 * Uses Redis (REDIS_URL) queue consumer when configured, plus periodic PostgreSQL
 * queued-job & expired-retention sweeps.
 */

import Redis from "ioredis";
import { getEnv, isRedisConfigured } from "../src/lib/config/env";
import { getPgliteInstance, withServiceRoleDb } from "../src/lib/db";
import { executeUniversalInvestigation } from "../src/lib/engine/orchestrator";
import { logger } from "../src/lib/logger";

const POLL_INTERVAL_MS = 5_000;
let shuttingDown = false;

async function runRetentionSweep() {
  await withServiceRoleDb(async (tx) => {
    const policies = await tx.query<{
      workspace_id: string;
      investigation_retention_days: number;
      audit_retention_days: number;
      auto_hard_delete_expired: boolean;
    }>(
      "SELECT workspace_id, investigation_retention_days, audit_retention_days, auto_hard_delete_expired FROM public.retention_policies WHERE auto_hard_delete_expired = true"
    );

    for (const p of policies.rows) {
      const deletedInvs = await tx.query<{ id: string }>(
        `DELETE FROM public.investigations
         WHERE workspace_id = $1 AND created_at < NOW() - ($2::text || ' days')::interval
         RETURNING id`,
        [p.workspace_id, String(p.investigation_retention_days)]
      );
      const deletedAudits = await tx.query<{ id: string }>(
        `DELETE FROM public.audit_events
         WHERE workspace_id = $1 AND created_at < NOW() - ($2::text || ' days')::interval
         RETURNING id`,
        [p.workspace_id, String(p.audit_retention_days)]
      );
      if (deletedInvs.rows.length > 0 || deletedAudits.rows.length > 0) {
        logger.info("Worker retention policy hard-deleted expired records", {
          workspaceId: p.workspace_id,
          deletedInvestigations: deletedInvs.rows.length,
          deletedAuditEvents: deletedAudits.rows.length,
        });
      }
    }
  });
}

async function startWorker() {
  const env = getEnv();
  const db = await getPgliteInstance();

  logger.info("Sentinel OSINT background worker initialized", {
    nodeEnv: env.NODE_ENV,
    redisConfigured: isRedisConfigured(),
  });

  let redis: Redis | null = null;
  if (isRedisConfigured() && env.REDIS_URL) {
    redis = new Redis(env.REDIS_URL, { maxRetriesPerRequest: 3 });
    redis.on("error", (err) => {
      logger.error("Redis connection error in background worker", { error: err.message });
    });
    logger.info("Connected to Redis queue transport");
  }

  const handleShutdown = () => {
    shuttingDown = true;
    redis?.disconnect();
  };
  process.on("SIGINT", handleShutdown);
  process.on("SIGTERM", handleShutdown);

  let tick = 0;
  while (!shuttingDown) {
    try {
      if (redis && redis.status === "ready") {
        const rawJob = await redis.lpop("sentinel:investigation_queue");
        if (rawJob) {
          const payload = JSON.parse(rawJob) as {
            userId: string;
            workspaceId: string;
            input: unknown;
          };
          await executeUniversalInvestigation({
            userId: payload.userId,
            workspaceId: payload.workspaceId,
            input: payload.input,
          });
        }
      }

      if (tick % 60 === 0) {
        await runRetentionSweep();
      }
      tick++;
    } catch (err) {
      logger.error("Worker loop error", { error: (err as Error).message });
    }

    await new Promise((resolve) => setTimeout(resolve, POLL_INTERVAL_MS));
  }

  await db.close();
  logger.info("Sentinel OSINT worker exited cleanly.");
}

startWorker().catch((err) => {
  logger.error("Fatal worker startup failure", { error: (err as Error).message });
  process.exit(1);
});
