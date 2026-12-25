import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import {
  confirmAndEnableTotpMfa,
  enrollUserTotpMfa,
  requireServerSession,
} from "@/lib/auth/session";
import { getClientIp, handleApiError } from "@/lib/api-helpers";

export async function POST(req: NextRequest) {
  try {
    const user = await requireServerSession();
    const input = z
      .object({
        password: z.string().min(1).max(128),
        currentCode: z.string().trim().max(8).optional(),
      })
      .parse(await req.json());
    const enrollment = await enrollUserTotpMfa(user.id, user.email, input, {
      ipAddress: getClientIp(req),
    });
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
