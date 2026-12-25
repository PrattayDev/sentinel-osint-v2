import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { requireServerSession } from "@/lib/auth/session";
import { withUserRls } from "@/lib/db";
import { handleApiError } from "@/lib/api-helpers";

export async function GET(req: NextRequest) {
  try {
    const user = await requireServerSession();
    const invId = new URL(req.url).searchParams.get("investigationId");

    const graph = await withUserRls(user.id, async (tx) => {
      const params: unknown[] = [user.defaultWorkspaceId];
      let entityInvClause = "";
      let linkInvClause = "";
      if (invId) {
        z.string().uuid().parse(invId);
        params.push(invId);
        entityInvClause =
          "AND id IN (SELECT entity_id FROM public.investigation_entities WHERE investigation_id = $2)";
        linkInvClause = "AND l.investigation_id = $2";
      }

      const [entities, relationships] = await Promise.all([
        tx.query(
          `SELECT id, investigation_id, entity_type, canonical_value, label, confidence, attributes, layout_position, first_seen_at, last_seen_at
           FROM public.entities
           WHERE workspace_id = $1 ${entityInvClause}
           ORDER BY last_seen_at DESC
           LIMIT 250`,
          params
        ),
        tx.query(
          // One link per relationship: the selected investigation's, or the latest one with evidence
          `SELECT r.id, link.investigation_id, r.source_entity_id, r.target_entity_id,
                  r.relationship_type, r.source_provider, link.evidence_source_id,
                  r.confidence, r.verification_status, r.observed_at,
                  es.citation_label, es.source_url
           FROM public.entity_relationships r
           JOIN LATERAL (
             SELECT l.investigation_id, l.evidence_source_id
             FROM public.investigation_relationships l
             WHERE l.relationship_id = r.id ${linkInvClause}
             ORDER BY (l.evidence_source_id IS NULL), l.created_at DESC
             LIMIT 1
           ) link ON true
           LEFT JOIN public.evidence_sources es ON es.id = link.evidence_source_id
           WHERE r.workspace_id = $1
           LIMIT 400`,
          params
        ),
      ]);

      return {
        entities: entities.rows,
        relationships: relationships.rows,
      };
    });

    return NextResponse.json(graph);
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
          action: z.literal("save_positions"),
          positions: z.array(
            z.object({
              entityId: z.string().uuid(),
              x: z.number(),
              y: z.number(),
            })
          ),
        }),
        z.object({
          action: z.literal("update_verification"),
          relationshipId: z.string().uuid(),
          verificationStatus: z.enum([
            "automated",
            "analyst_verified",
            "disputed",
            "coincidental_match",
          ]),
        }),
      ])
      .parse(await req.json());

    await withUserRls(user.id, async (tx) => {
      if (body.action === "save_positions") {
        for (const p of body.positions.slice(0, 250)) {
          await tx.query(
            "UPDATE public.entities SET layout_position = $1::jsonb WHERE id = $2 AND workspace_id = $3",
            [JSON.stringify({ x: p.x, y: p.y }), p.entityId, user.defaultWorkspaceId]
          );
        }
      } else {
        await tx.query(
          "UPDATE public.entity_relationships SET verification_status = $1 WHERE id = $2 AND workspace_id = $3",
          [body.verificationStatus, body.relationshipId, user.defaultWorkspaceId]
        );
      }
    });

    return NextResponse.json({ success: true });
  } catch (err) {
    return handleApiError(err);
  }
}
