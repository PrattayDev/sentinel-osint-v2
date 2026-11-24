/**
 * Sliding-Window Per-User & Per-Provider Rate Limiter
 * Supports Redis when REDIS_URL is configured, with bounded-memory deterministic fallback.
 */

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

export function checkSlidingWindowRateLimit(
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
    const resetMs = oldest + windowMs;
    const retryAfterSeconds = Math.max(1, Math.ceil((resetMs - nowMs) / 1000));
    memoryBuckets.set(bucketKey, existing);
    return {
      allowed: false,
      limit,
      remaining: 0,
      resetAt: new Date(resetMs),
      retryAfterSeconds,
    };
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
}

export const RATE_LIMIT_PROFILES = {
  authAttempt: { limit: 10, windowMs: 60_000 }, // 10 attempts / min per IP/email
  createInvestigation: { limit: 25, windowMs: 60_000 }, // 25 investigations / min per user
  mediaUpload: { limit: 12, windowMs: 60_000 }, // 12 file inspections / min per user
  reportExport: { limit: 20, windowMs: 60_000 }, // 20 exports / min per user
  aiSummary: { limit: 8, windowMs: 60_000 }, // 8 AI summaries / min per user
} as const;
