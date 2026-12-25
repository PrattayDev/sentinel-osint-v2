import { NextRequest, NextResponse } from "next/server";
import { registerUserAccount, setSessionCookieOnResponse } from "@/lib/auth/session";
import { enforceApiRateLimit, getClientIp, handleApiError } from "@/lib/api-helpers";
import { RATE_LIMIT_PROFILES } from "@/lib/security/rate-limiter";

export async function POST(req: NextRequest) {
  try {
    const ip = getClientIp(req);
    const limited = await enforceApiRateLimit(`auth:register:${ip}`, RATE_LIMIT_PROFILES.authAttempt);
    if (limited) return limited;

    const body = await req.json();
    const { user, sessionToken } = await registerUserAccount(body, {
      ipAddress: ip,
      userAgent: req.headers.get("user-agent") ?? undefined,
    });

    if (sessionToken) {
      await setSessionCookieOnResponse(sessionToken);
    }

    return NextResponse.json({ user }, { status: 201 });
  } catch (err) {
    return handleApiError(err);
  }
}
