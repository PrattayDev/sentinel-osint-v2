import { after, NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import {
  completePasswordReset,
  requestPasswordResetToken,
  shouldDeferPasswordReset,
} from "@/lib/auth/session";
import { enforceApiRateLimit, getClientIp, handleApiError } from "@/lib/api-helpers";
import { RATE_LIMIT_PROFILES } from "@/lib/security/rate-limiter";
import { logger } from "@/lib/logger";

const RESET_MESSAGE =
  "If an account exists for that email, password reset instructions have been issued.";

export async function POST(req: NextRequest) {
  try {
    const ip = getClientIp(req);
    const limited = await enforceApiRateLimit(`auth:reset:${ip}`, RATE_LIMIT_PROFILES.authAttempt);
    if (limited) return limited;

    const { email } = z.object({ email: z.string().email() }).parse(await req.json());

    if (shouldDeferPasswordReset()) {
      after(async () => {
        try {
          await requestPasswordResetToken(email);
        } catch (err) {
          logger.error("Password reset request failed", { error: (err as Error).message });
        }
      });
      return NextResponse.json({ message: RESET_MESSAGE });
    }

    // localDevResetToken is only ever set outside production when email is not configured
    const { localDevResetToken } = await requestPasswordResetToken(email);
    return NextResponse.json({
      message: RESET_MESSAGE,
      ...(localDevResetToken ? { localDevResetToken } : {}),
    });
  } catch (err) {
    return handleApiError(err);
  }
}

export async function PUT(req: NextRequest) {
  try {
    const ip = getClientIp(req);
    const limited = await enforceApiRateLimit(`auth:reset-complete:${ip}`, RATE_LIMIT_PROFILES.authAttempt);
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
