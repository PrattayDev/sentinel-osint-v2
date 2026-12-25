import { NextRequest, NextResponse } from "next/server";
import { loginUserAccount, setSessionCookieOnResponse } from "@/lib/auth/session";
import { enforceApiRateLimit, getClientIp, handleApiError } from "@/lib/api-helpers";
import { RATE_LIMIT_PROFILES } from "@/lib/security/rate-limiter";

export async function POST(req: NextRequest) {
  try {
    const ip = getClientIp(req);
    const limited = await enforceApiRateLimit(`auth:login:${ip}`, RATE_LIMIT_PROFILES.authAttempt);
    if (limited) return limited;

    const body = await req.json();
    const { user, sessionToken } = await loginUserAccount(body, {
      ipAddress: ip,
      userAgent: req.headers.get("user-agent") ?? undefined,
    });

    if (sessionToken) {
      await setSessionCookieOnResponse(sessionToken);
    }

    return NextResponse.json({ user });
  } catch (err) {
    return handleApiError(err);
  }
}
