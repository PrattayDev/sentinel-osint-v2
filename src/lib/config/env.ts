import { z } from "zod";
import crypto from "node:crypto";

const envSchema = z.object({
  NODE_ENV: z.enum(["development", "test", "production"]).default("development"),
  NEXT_PUBLIC_APP_URL: z.string().url().default("http://localhost:3000"),
  SESSION_SECRET: z.string().optional(),

  // Supabase / PostgreSQL
  NEXT_PUBLIC_SUPABASE_URL: z.string().optional(),
  NEXT_PUBLIC_SUPABASE_ANON_KEY: z.string().optional(),
  SUPABASE_SERVICE_ROLE_KEY: z.string().optional(),
  DATABASE_URL: z.string().optional(),
  DATABASE_URL_POOLED: z.string().optional(),
  POSTGRES_URL: z.string().optional(),
  POSTGRES_PRISMA_URL: z.string().optional(),
  POSTGRES_URL_NON_POOLING: z.string().optional(),
  PGLITE_DATA_DIR: z.string().optional(),

  // Redis Queue / Rate Limiter
  REDIS_URL: z.string().optional(),

  // Authenticated OSINT Provider Keys
  VIRUSTOTAL_API_KEY: z.string().optional(),
  ABUSEIPDB_API_KEY: z.string().optional(),
  GOOGLE_SAFE_BROWSING_API_KEY: z.string().optional(),
  HIBP_API_KEY: z.string().optional(),
  IPINFO_TOKEN: z.string().optional(),
  SHODAN_API_KEY: z.string().optional(),
  CENSYS_API_ID: z.string().optional(),
  CENSYS_API_SECRET: z.string().optional(),
  CENSYS_PAT: z.string().optional(),
  BRAVE_SEARCH_API_KEY: z.string().optional(),
  GITHUB_TOKEN: z.string().optional(),
  THREATFOX_AUTH_KEY: z.string().optional(),
  OPENCTI_URL: z.string().optional(),
  OPENCTI_TOKEN: z.string().optional(),

  // Local Binary Paths
  EXIFTOOL_PATH: z.string().optional(),
  TESSERACT_PATH: z.string().optional(),

  // Email Delivery (Resend)
  RESEND_API_KEY: z.string().optional(),
  EMAIL_FROM: z.string().optional(),

  // Optional AI Layer
  AI_API_KEY: z.string().optional(),
  AI_BASE_URL: z.string().optional(),
  AI_MODEL: z.string().default("gemini-2.5-flash"),
});

export type AppEnv = z.infer<typeof envSchema>;

let cachedFallbackSecret: string | null = null;

function nonEmpty(value?: string): string | undefined {
  if (!value) return undefined;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

export function getEnv(): AppEnv {
  const parsed = envSchema.safeParse(process.env);
  if (!parsed.success) {
    throw new Error(
      `Invalid environment configuration: ${parsed.error.issues
        .map((i) => `${i.path.join(".")}: ${i.message}`)
        .join("; ")}`
    );
  }
  const data = parsed.data;
  const isNextBuildPhase = process.env.NEXT_PHASE === "phase-production-build";
  if (
    data.NODE_ENV === "production" &&
    !isNextBuildPhase &&
    (!nonEmpty(data.SESSION_SECRET) ||
      data.SESSION_SECRET === "replace-with-at-least-32-bytes-cryptographically-random-hex" ||
      data.SESSION_SECRET!.length < 32)
  ) {
    throw new Error(
      "Production security error: SESSION_SECRET must be explicitly set to at least 32 random characters."
    );
  }
  return data;
}

export function getSessionSecret(): string {
  const env = getEnv();
  const explicit = nonEmpty(env.SESSION_SECRET);
  if (
    explicit &&
    explicit !== "replace-with-at-least-32-bytes-cryptographically-random-hex" &&
    explicit.length >= 32
  ) {
    return explicit;
  }
  if (!cachedFallbackSecret) {
    // Deterministic per-workspace dev fallback derived from machine path so dev reloads don't drop sessions,
    // while strictly rejected in NODE_ENV=production above.
    cachedFallbackSecret = crypto
      .createHash("sha256")
      .update(`sentinel-dev-secret::${process.cwd()}`)
      .digest("hex");
  }
  return cachedFallbackSecret;
}

export function isSupabaseConfigured(): boolean {
  const env = getEnv();
  return Boolean(
    nonEmpty(env.NEXT_PUBLIC_SUPABASE_URL) &&
      nonEmpty(env.NEXT_PUBLIC_SUPABASE_ANON_KEY) &&
      env.NEXT_PUBLIC_SUPABASE_URL!.startsWith("http")
  );
}

export function isRedisConfigured(): boolean {
  const env = getEnv();
  return Boolean(nonEmpty(env.REDIS_URL));
}

export function isResendConfigured(): boolean {
  const env = getEnv();
  return Boolean(nonEmpty(env.RESEND_API_KEY));
}

export function isAiConfigured(): boolean {
  const env = getEnv();
  return Boolean(nonEmpty(env.AI_API_KEY));
}

export function getRemotePostgresUrl(): string | undefined {
  const env = getEnv();
  if (env.NODE_ENV === "test") {
    return undefined;
  }
  const candidates = [
    env.DATABASE_URL_POOLED,
    env.DATABASE_URL,
    env.POSTGRES_PRISMA_URL,
    env.POSTGRES_URL,
    env.POSTGRES_URL_NON_POOLING,
  ];
  for (const val of candidates) {
    const cleaned = nonEmpty(val);
    if (cleaned && /^postgres(ql)?:\/\//i.test(cleaned)) {
      return cleaned;
    }
  }
  return undefined;
}

export function isRemotePostgresConfigured(): boolean {
  return Boolean(getRemotePostgresUrl());
}

export function getRuntimeSummary() {
  const env = getEnv();
  const hasRemotePg = isRemotePostgresConfigured();
  const databaseBackend = isSupabaseConfigured()
    ? ("supabase" as const)
    : hasRemotePg
      ? ("remote_postgres" as const)
      : process.env.VERCEL === "1"
        ? ("ephemeral_pglite_vercel" as const)
        : ("local_postgres_pglite" as const);
  const emailDelivery = isSupabaseConfigured()
    ? ("supabase" as const)
    : isResendConfigured()
      ? ("resend" as const)
      : ("not_configured" as const);
  return {
    nodeEnv: env.NODE_ENV,
    databaseBackend,
    persistentDatabase: hasRemotePg || process.env.VERCEL !== "1",
    emailDelivery,
    workerMode: isRedisConfigured() ? ("redis_worker" as const) : ("inline_bounded" as const),
    aiAvailable: isAiConfigured(),
  };
}
