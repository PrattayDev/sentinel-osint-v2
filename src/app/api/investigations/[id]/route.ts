import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { requireServerSession } from "@/lib/auth/session";
import { withUserRls } from "@/lib/db";
import {
  cancelRunningInvestigation,
  getInvestigationDetails,
  rerunInvestigation,
} from "@/lib/engine/orchestrator";
import { recordAuditEvent } from "@/lib/security/audit";
import { enforceApiRateLimit, getClientIp, handleApiError } from "@/lib/api-helpers";
import { RATE_LIMIT_PROFILES } from "@/lib/security/rate-limiter";

const uuidParamSchema = z.string().uuid("Invalid investigation UUID");

export async function GET(
  _req: NextRequest,
  context: { params: Promise<{ id: string }> }
) {
  try {
    const user = await requireServerSession();
    const { id } = await context.params;
    const invId = uuidParamSchema.parse(id);

    const details = await getInvestigationDetails(user.id, invId);
    if (!details) {
      return NextResponse.json(
        { error: "Investigation not found or access denied.", code: "NOT_FOUND" },
        { status: 404 }
      );
    }

    return NextResponse.json(details);
  } catch (err) {
    return handleApiError(err);
  }
}

export async function POST(
  req: NextRequest,
  context: { params: Promise<{ id: string }> }
) {
  try {
    const user = await requireServerSession();
    const { id } = await context.params;
    const invId = uuidParamSchema.parse(id);
    const { action } = z
      .object({ action: z.enum(["cancel", "rerun"]) })
      .parse(await req.json());

    if (action === "cancel") {
      const details = await getInvestigationDetails(user.id, invId);
      if (!details) {
        return NextResponse.json({ error: "Not found" }, { status: 404 });
      }
      const aborted = cancelRunningInvestigation(invId);
      await withUserRls(user.id, async (tx) => {
        await tx.query(
          "UPDATE public.investigations SET status = 'cancelled', completed_at = NOW() WHERE id = $1 AND status IN ('queued', 'running')",
          [invId]
        );
        await tx.query(
          "UPDATE public.investigation_jobs SET status = 'cancelled', cancel_requested = true, completed_at = NOW() WHERE investigation_id = $1 AND status IN ('queued', 'running')",
          [invId]
        );
      });
      return NextResponse.json({ cancelled: true, inFlightAborted: aborted });
    }

    // Re-runs cost the same as new investigations, so they share one bucket
    const limited = await enforceApiRateLimit(
      `inv:create:${user.id}`,
      RATE_LIMIT_PROFILES.createInvestigation
    );
    if (limited) return limited;

    const rerunResult = await rerunInvestigation(user.id, invId, getClientIp(req));
    return NextResponse.json(rerunResult, { status: 201 });
  } catch (err) {
    return handleApiError(err);
  }
}

export async function DELETE(
  req: NextRequest,
  context: { params: Promise<{ id: string }> }
) {
  try {
    const user = await requireServerSession();
    const { id } = await context.params;
    const invId = uuidParamSchema.parse(id);

    const deleted = await withUserRls(user.id, async (tx) => {
      const res = await tx.query<{ id: string }>(
        "DELETE FROM public.investigations WHERE id = $1 RETURNING id",
        [invId]
      );
      return res.rows.length > 0;
    });

    if (!deleted) {
      return NextResponse.json(
        { error: "Investigation not found or permission denied.", code: "NOT_FOUND" },
        { status: 404 }
      );
    }

    await recordAuditEvent({
      workspaceId: user.defaultWorkspaceId,
      actorId: user.id,
      action: "investigation.deleted",
      resourceType: "investigation",
      resourceId: invId,
      ipAddress: getClientIp(req),
    });

    return NextResponse.json({ deleted: true });
  } catch (err) {
    return handleApiError(err);
  }
}
