import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

export function formatDateTime(iso?: string | Date | null): string {
  if (!iso) return "N/A";
  const d = iso instanceof Date ? iso : new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso);
  return d.toISOString().replace("T", " ").slice(0, 19) + " UTC";
}

/**
 * Validates and converts an untrusted timestamp (string, Date, or provider value)
 * into a PostgreSQL-safe ISO-8601 UTC string, falling back cleanly if malformed.
 */
export function toSafeIsoTimestamp(
  value: unknown,
  fallbackIso = new Date().toISOString()
): string {
  if (!value) return fallbackIso;
  if (value instanceof Date) {
    return Number.isNaN(value.getTime()) ? fallbackIso : value.toISOString();
  }
  if (typeof value === "string" || typeof value === "number") {
    const parsed = new Date(value);
    if (!Number.isNaN(parsed.getTime())) {
      const year = parsed.getUTCFullYear();
      if (year >= 1970 && year <= 2100) {
        return parsed.toISOString();
      }
    }
  }
  return fallbackIso;
}

/**
 * Combines an optional caller AbortSignal with a hard per-request timeout signal
 * so external OSINT provider requests always respect both analyst cancellation and timeouts.
 */
export function combineAbortSignals(
  signal: AbortSignal | undefined,
  timeoutMs: number
): AbortSignal {
  const timeoutSignal = AbortSignal.timeout(timeoutMs);
  if (!signal) return timeoutSignal;
  if (typeof AbortSignal.any === "function") {
    return AbortSignal.any([signal, timeoutSignal]);
  }
  return signal;
}
