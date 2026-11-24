import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { requireServerSession } from "@/lib/auth/session";
import { withUserRls } from "@/lib/db";
import { sanitizeUntrustedText } from "@/lib/security/sanitize";
import { recordAuditEvent } from "@/lib/security/audit";
import { AppError, getClientIp, handleApiError } from "@/lib/api-helpers";

const caseIdSchema = z.string().uuid("Invalid case UUID");

export async function GET(
  _req: NextRequest,
  context: { params: Promise<{ id: string }> }
) {
  try {
    const user = await requireServerSession();
    const { id } = await context.params;
    const caseId = caseIdSchema.parse(id);

    const payload = await withUserRls(user.id, async (tx) => {
      const caseRes = await tx.query<Record<string, unknown>>(
        "SELECT * FROM public.cases WHERE id = $1",
        [caseId]
      );
      if (caseRes.rows.length === 0) return null;

      const [linkedInvs, notes] = await Promise.all([
        tx.query(
          `SELECT i.id, i.title, i.target_type, i.normalized_target, i.status, i.summary_stats, i.created_at
           FROM public.case_investigations ci
           JOIN public.investigations i ON i.id = ci.investigation_id
           WHERE ci.case_id = $1
           ORDER BY ci.created_at DESC`,
          [caseId]
        ),
        tx.query(
          `SELECT cn.*, p.email AS author_email
           FROM public.case_notes cn
           LEFT JOIN public.profiles p ON p.id = cn.author_id
           WHERE cn.case_id = $1
           ORDER BY cn.created_at DESC`,
          [caseId]
        ),
      ]);

      return {
        case: caseRes.rows[0],
        investigations: linkedInvs.rows,
        notes: notes.rows,
      };
    });

    if (!payload) {
      return NextResponse.json(
        { error: "Case not found or access denied.", code: "NOT_FOUND" },
        { status: 404 }
      );
    }

    return NextResponse.json(payload);
  } catch (err) {
    return handleApiError(err);
  }
}

export async function PATCH(
  req: NextRequest,
  context: { params: Promise<{ id: string }> }
) {
  try {
    const user = await requireServerSession();
    const { id } = await context.params;
    const caseId = caseIdSchema.parse(id);
    const body = z
      .object({
        status: z.enum(["draft", "active", "completed", "archived"]).optional(),
        title: z.string().trim().min(3).max(180).optional(),
        description: z.string().trim().max(2000).optional(),
        scopeNotes: z.string().trim().max(2000).optional(),
        authorizationNotes: z.string().trim().max(2000).optional(),
        addNote: z.string().trim().min(1).max(4000).optional(),
        linkInvestigationId: z.string().uuid().optional(),
      })
      .parse(await req.json());

    const updated = await withUserRls(user.id, async (tx) => {
      const existing = await tx.query<{
        id: string;
        workspace_id: string;
        timeline_events: Array<Record<string, unknown>>;
      }>("SELECT id, workspace_id, timeline_events FROM public.cases WHERE id = $1", [caseId]);

      if (existing.rows.length === 0) return null;
      const wsId = existing.rows[0].workspace_id;
      const events = Array.isArray(existing.rows[0].timeline_events)
        ? [...existing.rows[0].timeline_events]
        : [];

      if (body.status) {
        events.push({
          timestamp: new Date().toISOString(),
          actor: user.email,
          event: `Case status changed to '${body.status}'`,
        });
      }

      if (body.addNote) {
        await tx.query(
          `INSERT INTO public.case_notes (case_id, workspace_id, author_id, content)
           VALUES ($1, $2, $3, $4)`,
          [caseId, wsId, user.id, sanitizeUntrustedText(body.addNote, 4000)]
        );
        events.push({
          timestamp: new Date().toISOString(),
          actor: user.email,
          event: "Added investigator note",
        });
      }

      if (body.linkInvestigationId) {
        const invCheck = await tx.query<{ id: string; normalized_target: string }>(
          "SELECT id, normalized_target FROM public.investigations WHERE id = $1 AND workspace_id = $2",
          [body.linkInvestigationId, wsId]
        );
        if (invCheck.rows.length === 0) {
          throw new AppError("Target investigation not found in workspace.", 404, "NOT_FOUND");
        }
        await tx.query(
          `INSERT INTO public.case_investigations (case_id, investigation_id, workspace_id, added_by)
           VALUES ($1, $2, $3, $4)
           ON CONFLICT (case_id, investigation_id) DO NOTHING`,
          [caseId, body.linkInvestigationId, wsId, user.id]
        );
        events.push({
          timestamp: new Date().toISOString(),
          actor: user.email,
          event: `Linked investigation (${invCheck.rows[0].normalized_target})`,
        });
      }

      const res = await tx.query<Record<string, unknown>>(
        `UPDATE public.cases
         SET status = COALESCE($1, status),
             title = COALESCE($2, title),
             description = COALESCE($3, description),
             scope_notes = COALESCE($4, scope_notes),
             authorization_notes = COALESCE($5, authorization_notes),
             timeline_events = $6::jsonb
         WHERE id = $7
         RETURNING *`,
        [
          body.status ?? null,
          body.title ? sanitizeUntrustedText(body.title, 180) : null,
          body.description !== undefined ? sanitizeUntrustedText(body.description, 2000) : null,
          body.scopeNotes !== undefined ? sanitizeUntrustedText(body.scopeNotes, 2000) : null,
          body.authorizationNotes !== undefined
            ? sanitizeUntrustedText(body.authorizationNotes, 2000)
            : null,
          JSON.stringify(events),
          caseId,
        ]
      );
      return res.rows[0];
    });

    if (!updated) {
      return NextResponse.json({ error: "Case not found or access denied." }, { status: 404 });
    }

    return NextResponse.json({ case: updated });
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
    const caseId = caseIdSchema.parse(id);

    const deleted = await withUserRls(user.id, async (tx) => {
      const res = await tx.query<{ id: string }>(
        "DELETE FROM public.cases WHERE id = $1 RETURNING id",
        [caseId]
      );
      return res.rows.length > 0;
    });

    if (!deleted) {
      return NextResponse.json({ error: "Case not found or permission denied." }, { status: 404 });
    }

    await recordAuditEvent({
      workspaceId: user.defaultWorkspaceId,
      actorId: user.id,
      action: "case.deleted",
      resourceType: "case",
      resourceId: caseId,
      ipAddress: getClientIp(req),
    });

    return NextResponse.json({ deleted: true });
  } catch (err) {
    return handleApiError(err);
  }
}
