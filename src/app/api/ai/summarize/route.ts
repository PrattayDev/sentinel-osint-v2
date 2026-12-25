import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { requireServerSession } from "@/lib/auth/session";
import { generateOptInAiSummary } from "@/lib/ai/summarizer";
import { enforceApiRateLimit, handleApiError } from "@/lib/api-helpers";
import { RATE_LIMIT_PROFILES } from "@/lib/security/rate-limiter";

export async function POST(req: NextRequest) {
  try {
    const user = await requireServerSession();
    const limited = await enforceApiRateLimit(`ai:sum:${user.id}`, RATE_LIMIT_PROFILES.aiSummary);
    if (limited) return limited;

    const { investigationId, explicitAnalystConsent } = z
      .object({
        investigationId: z.string().uuid(),
        explicitAnalystConsent: z.literal(true, {
          errorMap: () => ({
            message: "Explicit analyst consent is required for optional AI interpretation.",
          }),
        }),
      })
      .parse(await req.json());

    const result = await generateOptInAiSummary({
      userId: user.id,
      workspaceId: user.defaultWorkspaceId,
      investigationId,
      explicitAnalystConsent,
    });

    return NextResponse.json(result);
  } catch (err) {
    return handleApiError(err);
  }
}
