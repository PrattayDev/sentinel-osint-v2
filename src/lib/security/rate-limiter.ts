/**
 * Sliding-Window Per-User & Per-Provider Rate Limiter
 * Counts live in PostgreSQL, so every server instance enforces the same limit. If the database
 * cannot be reached, each instance falls back to counting in its own memory.
 */
import crypto from "node:crypto";
import { getSessionSecret } from "@/lib/config/env";
import { withServiceRoleDb } from "@/lib/db";
import { logger } from "@/lib/logger";

export interface RateLimitDecision {
  allowed: boolean;
  limit: number;
  remaining: number;
  resetAt: Date;
  retryAfterSeconds: number;
}

interface BucketEntry {
  timestamps: number[];
  windowMs: number;
}

const memoryBuckets = new Map<string, BucketEntry>();
const MAX_BUCKETS_BEFORE_PRUNE = 5_000;

function pruneExpiredBuckets(nowMs: number): void {
  for (const [key, entry] of memoryBuckets.entries()) {
    const cutoff = nowMs - entry.windowMs;
    const active = entry.timestamps.filter((ts) => ts > cutoff);
    if (active.length === 0) {
      memoryBuckets.delete(key);
    } else {
      entry.timestamps = active;
    }
  }
}

/** Buckets the database has refused, and until when. Lets a flood be refused without more queries. */
const deniedUntil = new Map<string, number>();
const CLEANUP_PROBABILITY = 0.01;

function denied(limit: number, resetMs: number, nowMs = Date.now()): RateLimitDecision {
  return {
    allowed: false,
    limit,
    remaining: 0,
    resetAt: new Date(resetMs),
    retryAfterSeconds: Math.max(1, Math.ceil((resetMs - nowMs) / 1000)),
  };
}

/** Keyed hash, so stored keys cannot be turned back into IP addresses. */
function hashBucketKey(bucketKey: string): string {
  return crypto.createHmac("sha256", getSessionSecret()).update(bucketKey).digest("hex");
}

async function countSharedRequest(
  bucketKey: string,
  limit: number,
  windowMs: number
): Promise<RateLimitDecision> {
  const row = await withServiceRoleDb(async (tx) => {
    // One atomic statement: parallel requests queue on the row and each sees the previous count.
    // Refused requests are not added, so they do not extend the wait.
    const res = await tx.query<{ allowed: boolean; used: number; reset_in_ms: number }>(
      `INSERT INTO public.rate_limit_buckets AS b (bucket_key, hits, allowed, expires_at)
       VALUES ($1, ARRAY[clock_timestamp()], true,
               clock_timestamp() + $3::int * INTERVAL '1 millisecond')
       ON CONFLICT (bucket_key) DO UPDATE SET
         (hits, allowed) = (
           SELECT COALESCE(array_agg(h ORDER BY h), '{}')
                    || CASE WHEN COUNT(*) < $2::int THEN ARRAY[clock_timestamp()] ELSE '{}' END,
                  COUNT(*) < $2::int
           FROM unnest(b.hits) AS h
           WHERE h > clock_timestamp() - $3::int * INTERVAL '1 millisecond'
         ),
         expires_at = EXCLUDED.expires_at
       RETURNING allowed, cardinality(hits) AS used,
         (EXTRACT(EPOCH FROM hits[1] - clock_timestamp()) * 1000 + $3::int)::int AS reset_in_ms`,
      [hashBucketKey(bucketKey), limit, windowMs]
    );
    return res.rows[0];
  });

  const nowMs = Date.now();
  if (!row.allowed) {
    const resetMs = nowMs + Math.max(0, row.reset_in_ms);
    if (deniedUntil.size >= MAX_BUCKETS_BEFORE_PRUNE) {
      for (const [key, until] of deniedUntil) if (until <= nowMs) deniedUntil.delete(key);
    }
    deniedUntil.set(bucketKey, resetMs);
    return denied(limit, resetMs, nowMs);
  }
  return {
    allowed: true,
    limit,
    remaining: Math.max(0, limit - row.used),
    resetAt: new Date(nowMs + windowMs),
    retryAfterSeconds: 0,
  };
}

async function deleteExpiredBuckets(): Promise<void> {
  try {
    await withServiceRoleDb((tx) =>
      tx.query(
        `DELETE FROM public.rate_limit_buckets WHERE bucket_key IN (
           SELECT bucket_key FROM public.rate_limit_buckets
           WHERE expires_at < NOW() LIMIT 1000 FOR UPDATE SKIP LOCKED
         )`
      )
    );
  } catch (err) {
    logger.warn("Could not delete expired rate limit buckets", { error: (err as Error).message });
  }
}

/** Counts a request against a limit shared by all server instances. */
export async function checkSlidingWindowRateLimit(
  bucketKey: string,
  limit: number,
  windowMs: number
): Promise<RateLimitDecision> {
  const until = deniedUntil.get(bucketKey);
  if (until !== undefined) {
    if (until > Date.now()) return denied(limit, until);
    deniedUntil.delete(bucketKey);
  }

  let decision: RateLimitDecision;
  try {
    decision = await countSharedRequest(bucketKey, limit, windowMs);
  } catch (err) {
    logger.error("Shared rate limit unavailable, limiting this instance only", {
      error: (err as Error).message,
    });
    return checkInMemoryRateLimit(bucketKey, limit, windowMs);
  }
  if (Math.random() < CLEANUP_PROBABILITY) await deleteExpiredBuckets();
  return decision;
}

function checkInMemoryRateLimit(
  bucketKey: string,
  limit: number,
  windowMs: number,
  nowMs = Date.now()
): RateLimitDecision {
  if (memoryBuckets.size > MAX_BUCKETS_BEFORE_PRUNE) {
    pruneExpiredBuckets(nowMs);
  }

  const cutoff = nowMs - windowMs;
  const existing = memoryBuckets.get(bucketKey) ?? { timestamps: [], windowMs };
  existing.windowMs = windowMs;
  existing.timestamps = existing.timestamps.filter((ts) => ts > cutoff);

  if (existing.timestamps.length >= limit) {
    const oldest = existing.timestamps[0] ?? nowMs;
    memoryBuckets.set(bucketKey, existing);
    return denied(limit, oldest + windowMs, nowMs);
  }

  existing.timestamps.push(nowMs);
  memoryBuckets.set(bucketKey, existing);

  return {
    allowed: true,
    limit,
    remaining: Math.max(0, limit - existing.timestamps.length),
    resetAt: new Date(nowMs + windowMs),
    retryAfterSeconds: 0,
  };
}

export function resetRateLimitBucketsForTesting(): void {
  memoryBuckets.clear();
  deniedUntil.clear();
}

export const RATE_LIMIT_PROFILES = {
  authAttempt: { limit: 10, windowMs: 60_000 }, // 10 attempts / min per IP/email
  createInvestigation: { limit: 25, windowMs: 60_000 }, // 25 investigations / min per user
  mediaUpload: { limit: 12, windowMs: 60_000 }, // 12 file inspections / min per user
  reportExport: { limit: 20, windowMs: 60_000 }, // 20 exports / min per user
  aiSummary: { limit: 8, windowMs: 60_000 }, // 8 AI summaries / min per user
} as const;
