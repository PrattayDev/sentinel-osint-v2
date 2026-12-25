import { NextRequest, NextResponse } from "next/server";
import { ZodError } from "zod";
import { AuthError } from "@/lib/auth/session";
import { TargetValidationError } from "@/lib/providers/validators";
import { SsrfBlockedError } from "@/lib/security/ssrf-guard";
import { FileSecurityError } from "@/lib/media/forensics";
import { checkSlidingWindowRateLimit } from "@/lib/security/rate-limiter";
import { logger } from "@/lib/logger";

export class AppError extends Error {
  public readonly statusCode: number;
  public readonly code: string;
  constructor(message: string, statusCode = 400, code = "BAD_REQUEST") {
    super(message);
    this.name = "AppError";
    this.statusCode = statusCode;
    this.code = code;
  }
}

export function getClientIp(req: NextRequest): string {
  const xff = req.headers.get("x-forwarded-for");
  if (xff) {
    return xff.split(",")[0].trim();
  }
  return req.headers.get("x-real-ip") ?? "127.0.0.1";
}

export async function enforceApiRateLimit(
  bucketKey: string,
  profile: { limit: number; windowMs: number }
): Promise<NextResponse | null> {
  const decision = await checkSlidingWindowRateLimit(bucketKey, profile.limit, profile.windowMs);
  if (!decision.allowed) {
    return NextResponse.json(
      {
        error: "Rate limit exceeded. Please wait before issuing additional requests.",
        code: "RATE_LIMITED",
        retryAfterSeconds: decision.retryAfterSeconds,
      },
      {
        status: 429,
        headers: {
          "Retry-After": String(decision.retryAfterSeconds),
          "X-RateLimit-Limit": String(decision.limit),
          "X-RateLimit-Remaining": "0",
        },
      }
    );
  }
  return null;
}

export function handleApiError(err: unknown): NextResponse {
  if (err instanceof AppError) {
    return NextResponse.json(
      { error: err.message, code: err.code },
      { status: err.statusCode }
    );
  }
  if (err instanceof AuthError) {
    return NextResponse.json(
      { error: err.message, code: err.code },
      { status: err.statusCode }
    );
  }
  if (err instanceof SyntaxError) {
    return NextResponse.json(
      { error: "Malformed JSON request body.", code: "INVALID_JSON" },
      { status: 400 }
    );
  }
  if (err instanceof ZodError) {
    return NextResponse.json(
      {
        error: err.issues.map((i) => `${i.path.join(".") || "input"}: ${i.message}`).join("; "),
        code: "VALIDATION_ERROR",
        issues: err.issues,
      },
      { status: 400 }
    );
  }
  if (err instanceof TargetValidationError) {
    return NextResponse.json(
      { error: err.message, code: err.code },
      { status: 400 }
    );
  }
  if (err instanceof SsrfBlockedError) {
    return NextResponse.json(
      { error: err.message, code: err.code },
      { status: 403 }
    );
  }
  if (err instanceof FileSecurityError) {
    return NextResponse.json(
      { error: err.message, code: err.code },
      {
        status:
          err.code === "FILE_TOO_LARGE"
            ? 413
            : err.code === "NOT_FOUND"
              ? 404
              : 400,
      }
    );
  }

  logger.error("Unhandled API error", {
    message: (err as Error)?.message ?? String(err),
  });

  const isProd = process.env.NODE_ENV === "production";
  return NextResponse.json(
    {
      error: isProd
        ? "An unexpected internal server error occurred."
        : (err as Error)?.message || "Internal server error",
      code: "INTERNAL_ERROR",
    },
    { status: 500 }
  );
}
