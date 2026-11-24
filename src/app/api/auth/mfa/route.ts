import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import {
  confirmAndEnableTotpMfa,
  enrollUserTotpMfa,
  requireServerSession,
} from "@/lib/auth/session";
import { handleApiError } from "@/lib/api-helpers";

export async function POST() {
  try {
    const user = await requireServerSession();
    const enrollment = await enrollUserTotpMfa(user.id, user.email);
    return NextResponse.json(enrollment);
  } catch (err) {
    return handleApiError(err);
  }
}

export async function PUT(req: NextRequest) {
  try {
    const user = await requireServerSession();
    const { code } = z.object({ code: z.string().min(6).max(8) }).parse(await req.json());
    await confirmAndEnableTotpMfa(user.id, code);
    return NextResponse.json({ enabled: true });
  } catch (err) {
    return handleApiError(err);
  }
}
