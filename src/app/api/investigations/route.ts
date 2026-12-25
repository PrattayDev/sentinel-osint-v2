import { NextRequest, NextResponse } from "next/server";
import { requireServerSession } from "@/lib/auth/session";
import { withUserRls } from "@/lib/db";
import {
  executeUniversalInvestigation,
  failInterruptedInvestigations,
} from "@/lib/engine/orchestrator";
import { enforceApiRateLimit, getClientIp, handleApiError } from "@/lib/api-helpers";
import { RATE_LIMIT_PROFILES } from "@/lib/security/rate-limiter";

export async function GET(req: NextRequest) {
  try {
    const user = await requireServerSession();
    const url = new URL(req.url);
    const targetType = url.searchParams.get("targetType");
    const q = url.searchParams.get("q")?.trim();

    const rows = await withUserRls(user.id, async (tx) => {
      await failInterruptedInvestigations(tx, user.defaultWorkspaceId);
      const params: unknown[] = [user.defaultWorkspaceId];
      let where = "WHERE workspace_id = $1";
      if (targetType && targetType !== "all") {
        params.push(targetType);
        where += ` AND target_type = $${params.length}`;
      }
      if (q) {
        params.push(`%${q}%`);
        where += ` AND (normalized_target ILIKE $${params.length} OR title ILIKE $${params.length})`;
      }
      const res = await tx.query(
        `SELECT id, title, target_type, target_value, normalized_target, scope_purpose,
                status, summary_stats, tags, started_at, completed_at, created_at
         FROM public.investigations
         ${where}
         ORDER BY created_at DESC
         LIMIT 100`,
        params
      );
      return res.rows;
    });

    return NextResponse.json({ investigations: rows });
  } catch (err) {
    return handleApiError(err);
  }
}

export async function POST(req: NextRequest) {
  try {
    const user = await requireServerSession();
    const limited = await enforceApiRateLimit(
      `inv:create:${user.id}`,
      RATE_LIMIT_PROFILES.createInvestigation
    );
    if (limited) return limited;

    const body = await req.json();
    const result = await executeUniversalInvestigation({
      userId: user.id,
      workspaceId: user.defaultWorkspaceId,
      input: body,
      ipAddress: getClientIp(req),
    });

    return NextResponse.json(result, { status: 201 });
  } catch (err) {
    return handleApiError(err);
  }
}
