import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { requireServerSession } from "@/lib/auth/session";
import { withUserRls } from "@/lib/db";
import { sanitizeUntrustedText } from "@/lib/security/sanitize";
import { recordAuditEvent } from "@/lib/security/audit";
import { getRuntimeSummary } from "@/lib/config/env";
import { getClientIp, handleApiError } from "@/lib/api-helpers";

export async function GET() {
  try {
    const user = await requireServerSession();
    const data = await withUserRls(user.id, async (tx) => {
      const [retRes, auditRes, wsRes] = await Promise.all([
        tx.query(
          "SELECT * FROM public.retention_policies WHERE workspace_id = $1",
          [user.defaultWorkspaceId]
        ),
        tx.query(
          "SELECT id, action, resource_type, resource_id, ip_address, metadata, created_at FROM public.audit_events WHERE workspace_id = $1 OR actor_id = $2 ORDER BY created_at DESC LIMIT 50",
          [user.defaultWorkspaceId, user.id]
        ),
        tx.query(
          "SELECT id, name, slug, is_personal, created_at FROM public.workspaces WHERE id = $1",
          [user.defaultWorkspaceId]
        ),
      ]);
      return {
        retentionPolicy: retRes.rows[0] ?? null,
        auditEvents: auditRes.rows,
        workspace: wsRes.rows[0] ?? null,
      };
    });

    return NextResponse.json({
      user,
      runtime: getRuntimeSummary(),
      ...data,
    });
  } catch (err) {
    return handleApiError(err);
  }
}

export async function PATCH(req: NextRequest) {
  try {
    const user = await requireServerSession();
    const body = z
      .object({
        fullName: z.string().trim().min(2).max(120).optional(),
        investigationRetentionDays: z.number().int().min(1).max(3650).optional(),
        auditRetentionDays: z.number().int().min(7).max(3650).optional(),
        autoRedactGeolocation: z.boolean().optional(),
        autoHardDeleteExpired: z.boolean().optional(),
        triggerRetentionPurgeNow: z.boolean().optional(),
      })
      .parse(await req.json());

    let purgedCount = 0;

    await withUserRls(user.id, async (tx) => {
      if (body.fullName) {
        await tx.query("UPDATE public.profiles SET full_name = $1 WHERE id = $2", [
          sanitizeUntrustedText(body.fullName, 120),
          user.id,
        ]);
      }

      if (
        body.investigationRetentionDays !== undefined ||
        body.auditRetentionDays !== undefined ||
        body.autoRedactGeolocation !== undefined ||
        body.autoHardDeleteExpired !== undefined
      ) {
        await tx.query(
          `UPDATE public.retention_policies
           SET investigation_retention_days = COALESCE($1, investigation_retention_days),
               audit_retention_days = COALESCE($2, audit_retention_days),
               auto_redact_geolocation = COALESCE($3, auto_redact_geolocation),
               auto_hard_delete_expired = COALESCE($4, auto_hard_delete_expired),
               updated_by = $5,
               updated_at = NOW()
           WHERE workspace_id = $6`,
          [
            body.investigationRetentionDays ?? null,
            body.auditRetentionDays ?? null,
            body.autoRedactGeolocation ?? null,
            body.autoHardDeleteExpired ?? null,
            user.id,
            user.defaultWorkspaceId,
          ]
        );
      }

      if (body.triggerRetentionPurgeNow) {
        const pol = await tx.query<{ investigation_retention_days: number }>(
          "SELECT investigation_retention_days FROM public.retention_policies WHERE workspace_id = $1",
          [user.defaultWorkspaceId]
        );
        const days = pol.rows[0]?.investigation_retention_days ?? 90;
        const delRes = await tx.query<{ id: string }>(
          `DELETE FROM public.investigations
           WHERE workspace_id = $1 AND created_at < NOW() - ($2::text || ' days')::interval
           RETURNING id`,
          [user.defaultWorkspaceId, String(days)]
        );
        purgedCount = delRes.rows.length;
      }
    });

    await recordAuditEvent({
      workspaceId: user.defaultWorkspaceId,
      actorId: user.id,
      action: body.triggerRetentionPurgeNow
        ? "retention.manual_purge"
        : "settings.updated",
      resourceType: "workspace",
      resourceId: user.defaultWorkspaceId,
      ipAddress: getClientIp(req),
      metadata: { purgedCount },
    });

    return NextResponse.json({ success: true, purgedCount });
  } catch (err) {
    return handleApiError(err);
  }
}
