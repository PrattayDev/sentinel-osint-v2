import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { requireServerSession } from "@/lib/auth/session";
import { withUserRls } from "@/lib/db";
import { sanitizeUntrustedText } from "@/lib/security/sanitize";
import { recordAuditEvent } from "@/lib/security/audit";
import { getClientIp, handleApiError } from "@/lib/api-helpers";

const createCaseSchema = z.object({
  title: z.string().trim().min(3, "Case title must be at least 3 characters").max(180),
  description: z.string().trim().max(2000).default(""),
  scopeNotes: z.string().trim().max(2000).default(""),
  authorizationNotes: z.string().trim().max(2000).default(""),
  status: z.enum(["draft", "active", "completed", "archived"]).default("active"),
  tags: z.array(z.string().trim().max(40)).max(15).default([]),
});

export async function GET(req: NextRequest) {
  try {
    const user = await requireServerSession();
    const statusFilter = new URL(req.url).searchParams.get("status");

    const cases = await withUserRls(user.id, async (tx) => {
      const params: unknown[] = [user.defaultWorkspaceId];
      let where = "WHERE c.workspace_id = $1";
      if (statusFilter && ["draft", "active", "completed", "archived"].includes(statusFilter)) {
        params.push(statusFilter);
        where += ` AND c.status = $2`;
      }
      const res = await tx.query(
        `SELECT c.*,
                (SELECT COUNT(*)::int FROM public.case_investigations ci WHERE ci.case_id = c.id) AS linked_investigations_count,
                (SELECT COUNT(*)::int FROM public.case_notes cn WHERE cn.case_id = c.id) AS notes_count
         FROM public.cases c
         ${where}
         ORDER BY c.updated_at DESC`,
        params
      );
      return res.rows;
    });

    return NextResponse.json({ cases });
  } catch (err) {
    return handleApiError(err);
  }
}

export async function POST(req: NextRequest) {
  try {
    const user = await requireServerSession();
    const input = createCaseSchema.parse(await req.json());

    const created = await withUserRls(user.id, async (tx) => {
      const timelineInit = [
        {
          timestamp: new Date().toISOString(),
          actor: user.email,
          event: `Case opened (${input.status})`,
        },
      ];
      const res = await tx.query<Record<string, unknown>>(
        `INSERT INTO public.cases
          (workspace_id, owner_id, title, description, scope_notes, authorization_notes, status, tags, timeline_events)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::jsonb)
         RETURNING *`,
        [
          user.defaultWorkspaceId,
          user.id,
          sanitizeUntrustedText(input.title, 180),
          sanitizeUntrustedText(input.description, 2000),
          sanitizeUntrustedText(input.scopeNotes, 2000),
          sanitizeUntrustedText(input.authorizationNotes, 2000),
          input.status,
          input.tags,
          JSON.stringify(timelineInit),
        ]
      );
      return res.rows[0];
    });

    await recordAuditEvent({
      workspaceId: user.defaultWorkspaceId,
      actorId: user.id,
      action: "case.created",
      resourceType: "case",
      resourceId: String(created.id),
      ipAddress: getClientIp(req),
    });

    return NextResponse.json({ case: created }, { status: 201 });
  } catch (err) {
    return handleApiError(err);
  }
}
