import { NextRequest, NextResponse } from "next/server";
import { mfaChangeSchema, regenerateRecoveryCodes, requireServerSession } from "@/lib/auth/session";
import { getClientIp, handleApiError } from "@/lib/api-helpers";

export async function POST(req: NextRequest) {
  try {
    const user = await requireServerSession();
    const input = mfaChangeSchema.parse(await req.json());
    const recoveryCodes = await regenerateRecoveryCodes(user.id, input, {
      ipAddress: getClientIp(req),
    });
    return NextResponse.json({ recoveryCodes });
  } catch (err) {
    return handleApiError(err);
  }
}
