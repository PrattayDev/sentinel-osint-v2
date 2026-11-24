import { NextResponse } from "next/server";
import {
  clearSessionCookieOnResponse,
  deleteUserAccountHard,
  getOptionalServerSession,
  requireServerSession,
} from "@/lib/auth/session";
import { handleApiError } from "@/lib/api-helpers";

export async function GET() {
  try {
    const user = await getOptionalServerSession();
    if (!user) {
      return NextResponse.json({ user: null }, { status: 401 });
    }
    return NextResponse.json({ user });
  } catch (err) {
    return handleApiError(err);
  }
}

export async function DELETE() {
  try {
    const user = await requireServerSession();
    await deleteUserAccountHard(user.id);
    await clearSessionCookieOnResponse();
    return NextResponse.json({ deleted: true });
  } catch (err) {
    return handleApiError(err);
  }
}
