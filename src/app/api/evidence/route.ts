import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { requireServerSession } from "@/lib/auth/session";
import { withUserRls } from "@/lib/db";
import { revealRedactedFindingGeolocation } from "@/lib/media/forensics";
import { getClientIp, handleApiError } from "@/lib/api-helpers";

export async function GET(req: NextRequest) {
  try {
    const user = await requireServerSession();
    const bookmarkedOnly = new URL(req.url).searchParams.get("bookmarked") === "true";

    const data = await withUserRls(user.id, async (tx) => {
      const [sourcesRes, findingsRes] = await Promise.all([
        tx.query(
          `SELECT id, investigation_id, provider_id, source_name, source_url, source_type,
                  content_hash, queried_at, observed_at, bookmarked, citation_label, created_at
           FROM public.evidence_sources
           WHERE workspace_id = $1 ${bookmarkedOnly ? "AND bookmarked = true" : ""}
           ORDER BY created_at DESC
           LIMIT 150`,
          [user.defaultWorkspaceId]
        ),
        tx.query(
          `SELECT id, investigation_id, evidence_source_id, provider_id, module, feature_code,
                  category, title, summary, severity, confidence, sensitivity, attributes,
                  tags, bookmarked, observed_at, queried_at, created_at
           FROM public.findings
           WHERE workspace_id = $1 ${bookmarkedOnly ? "AND bookmarked = true" : ""}
           ORDER BY created_at DESC
           LIMIT 200`,
          [user.defaultWorkspaceId]
        ),
      ]);

      return {
        sources: sourcesRes.rows,
        findings: findingsRes.rows,
      };
    });

    return NextResponse.json(data);
  } catch (err) {
    return handleApiError(err);
  }
}

export async function PATCH(req: NextRequest) {
  try {
    const user = await requireServerSession();
    const body = z
      .discriminatedUnion("action", [
        z.object({
          action: z.literal("bookmark_finding"),
          findingId: z.string().uuid(),
          bookmarked: z.boolean(),
        }),
        z.object({
          action: z.literal("bookmark_source"),
          sourceId: z.string().uuid(),
          bookmarked: z.boolean(),
        }),
        z.object({
          action: z.literal("tag_finding"),
          findingId: z.string().uuid(),
          tags: z.array(z.string().trim().max(40)).max(15),
        }),
        z.object({
          action: z.literal("reveal_geolocation"),
          findingId: z.string().uuid(),
          justification: z.string().trim().min(5).max(300),
        }),
      ])
      .parse(await req.json());

    if (body.action === "reveal_geolocation") {
      const coordinates = await revealRedactedFindingGeolocation({
        userId: user.id,
        workspaceId: user.defaultWorkspaceId,
        findingId: body.findingId,
        justification: body.justification,
        ipAddress: getClientIp(req),
      });
      return NextResponse.json({ revealed: coordinates });
    }

    await withUserRls(user.id, async (tx) => {
      if (body.action === "bookmark_finding") {
        await tx.query(
          "UPDATE public.findings SET bookmarked = $1 WHERE id = $2 AND workspace_id = $3",
          [body.bookmarked, body.findingId, user.defaultWorkspaceId]
        );
      } else if (body.action === "bookmark_source") {
        await tx.query(
          "UPDATE public.evidence_sources SET bookmarked = $1 WHERE id = $2 AND workspace_id = $3",
          [body.bookmarked, body.sourceId, user.defaultWorkspaceId]
        );
      } else if (body.action === "tag_finding") {
        await tx.query(
          "UPDATE public.findings SET tags = $1 WHERE id = $2 AND workspace_id = $3",
          [body.tags, body.findingId, user.defaultWorkspaceId]
        );
      }
    });

    return NextResponse.json({ success: true });
  } catch (err) {
    return handleApiError(err);
  }
}
