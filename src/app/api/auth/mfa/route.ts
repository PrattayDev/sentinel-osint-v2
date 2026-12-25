import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import {
  confirmAndEnableTotpMfa,
  countRemainingRecoveryCodes,
  disableTotpMfa,
  enrollUserTotpMfa,
  mfaChangeSchema,
  requireServerSession,
} from "@/lib/auth/session";
import { getClientIp, handleApiError } from "@/lib/api-helpers";

export async function GET() {
  try {
    const user = await requireServerSession();
    return NextResponse.json({
      enabled: user.mfaEnabled,
      recoveryCodesRemaining: await countRemainingRecoveryCodes(user.id),
    });
  } catch (err) {
    return handleApiError(err);
  }
}

export async function DELETE(req: NextRequest) {
  try {
    const user = await requireServerSession();
    const input = mfaChangeSchema.parse(await req.json());
    await disableTotpMfa(user.id, input, { ipAddress: getClientIp(req) });
    return NextResponse.json({ enabled: false });
  } catch (err) {
    return handleApiError(err);
  }
}

export async function POST(req: NextRequest) {
  try {
    const user = await requireServerSession();
    const input = mfaChangeSchema.parse(await req.json());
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
    const recoveryCodes = await confirmAndEnableTotpMfa(user.id, code);
    return NextResponse.json({ enabled: true, recoveryCodes });
  } catch (err) {
    return handleApiError(err);
  }
}
