import { cookies } from "next/headers";
import { NextResponse } from "next/server";
import {
  clearSessionCookieOnResponse,
  revokeSessionToken,
  SESSION_COOKIE_NAME,
} from "@/lib/auth/session";
import { handleApiError } from "@/lib/api-helpers";

export async function POST() {
  try {
    const cookieStore = await cookies();
    const rawToken = cookieStore.get(SESSION_COOKIE_NAME)?.value;
    await revokeSessionToken(rawToken);
    await clearSessionCookieOnResponse();
    return NextResponse.json({ success: true });
  } catch (err) {
    return handleApiError(err);
  }
}
