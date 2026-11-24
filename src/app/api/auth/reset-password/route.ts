import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { completePasswordReset, requestPasswordResetToken } from "@/lib/auth/session";
import { enforceApiRateLimit, getClientIp, handleApiError } from "@/lib/api-helpers";
import { RATE_LIMIT_PROFILES } from "@/lib/security/rate-limiter";

export async function POST(req: NextRequest) {
  try {
    const ip = getClientIp(req);
    const limited = enforceApiRateLimit(`auth:reset:${ip}`, RATE_LIMIT_PROFILES.authAttempt);
    if (limited) return limited;

    const { email } = z.object({ email: z.string().email() }).parse(await req.json());
    const result = await requestPasswordResetToken(email);
    return NextResponse.json({
      message: "If an account exists for that email, password reset instructions have been issued.",
      ...result,
    });
  } catch (err) {
    return handleApiError(err);
  }
}

export async function PUT(req: NextRequest) {
  try {
    const ip = getClientIp(req);
    const limited = enforceApiRateLimit(`auth:reset-complete:${ip}`, RATE_LIMIT_PROFILES.authAttempt);
    if (limited) return limited;

    const { token, newPassword } = z
      .object({
        token: z.string().min(10),
        newPassword: z.string().min(10),
      })
      .parse(await req.json());

    await completePasswordReset(token, newPassword);
    return NextResponse.json({ success: true });
  } catch (err) {
    return handleApiError(err);
  }
}
