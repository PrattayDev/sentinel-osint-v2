type LogLevel = "debug" | "info" | "warn" | "error";

const SENSITIVE_KEY_PATTERN =
  /password|secret|token|apikey|api_key|authorization|cookie|totp|hibp|private/i;

function redactObject(value: unknown, depth = 0): unknown {
  if (depth > 5) return "[Truncated]";
  if (value === null || value === undefined) return value;
  if (typeof value === "string") {
    if (value.length > 1000) return `${value.slice(0, 1000)}...[truncated]`;
    return value;
  }
  if (typeof value !== "object") return value;
  if (Array.isArray(value)) {
    return value.slice(0, 50).map((item) => redactObject(item, depth + 1));
  }
  const output: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    if (SENSITIVE_KEY_PATTERN.test(k)) {
      output[k] = "[REDACTED]";
    } else {
      output[k] = redactObject(v, depth + 1);
    }
  }
  return output;
}

function writeLog(level: LogLevel, message: string, meta?: Record<string, unknown>) {
  if (process.env.NODE_ENV === "test" && level !== "error") {
    return;
  }
  const entry = {
    timestamp: new Date().toISOString(),
    service: "sentinel-osint",
    level,
    message,
    ...(meta ? { meta: redactObject(meta) } : {}),
  };
  const serialized = JSON.stringify(entry);
  if (level === "error") {
    console.error(serialized);
  } else if (level === "warn") {
    console.warn(serialized);
  } else {
    console.log(serialized);
  }
}

export const logger = {
  debug: (msg: string, meta?: Record<string, unknown>) => writeLog("debug", msg, meta),
  info: (msg: string, meta?: Record<string, unknown>) => writeLog("info", msg, meta),
  warn: (msg: string, meta?: Record<string, unknown>) => writeLog("warn", msg, meta),
  error: (msg: string, meta?: Record<string, unknown>) => writeLog("error", msg, meta),
};
