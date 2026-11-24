import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { requireServerSession } from "@/lib/auth/session";
import { withUserRls } from "@/lib/db";
import { sanitizeUntrustedText } from "@/lib/security/sanitize";
import { recordAuditEvent } from "@/lib/security/audit";
import { getClientIp, handleApiError } from "@/lib/api-helpers";

const assetSchema = z.object({
  assetType: z.enum(["domain", "ip", "cidr", "url"]),
  assetValue: z.string().trim().min(2).max(255),
  ownershipAttestation: z.string().trim().min(5).max(500),
});

export async function GET() {
  try {
    const user = await requireServerSession();
    const assets = await withUserRls(user.id, async (tx) => {
      const res = await tx.query(
        "SELECT * FROM public.authorized_assets WHERE workspace_id = $1 ORDER BY created_at DESC",
        [user.defaultWorkspaceId]
      );
      return res.rows;
    });
    return NextResponse.json({ assets });
  } catch (err) {
    return handleApiError(err);
  }
}

export async function POST(req: NextRequest) {
  try {
    const user = await requireServerSession();
    const input = assetSchema.parse(await req.json());
    const asset = await withUserRls(user.id, async (tx) => {
      const res = await tx.query(
        `INSERT INTO public.authorized_assets
          (workspace_id, added_by, asset_type, asset_value, ownership_attestation)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (workspace_id, asset_type, asset_value) DO UPDATE SET ownership_attestation = EXCLUDED.ownership_attestation
         RETURNING *`,
        [
          user.defaultWorkspaceId,
          user.id,
          input.assetType,
          sanitizeUntrustedText(input.assetValue, 255),
          sanitizeUntrustedText(input.ownershipAttestation, 500),
        ]
      );
      return res.rows[0];
    });
    return NextResponse.json({ asset }, { status: 201 });
  } catch (err) {
    return handleApiError(err);
  }
}

export async function DELETE(req: NextRequest) {
  try {
    const user = await requireServerSession();
    const id = z.string().uuid("Invalid asset UUID").parse(new URL(req.url).searchParams.get("id"));
    const deleted = await withUserRls(user.id, async (tx) => {
      const res = await tx.query<{ id: string }>(
        "DELETE FROM public.authorized_assets WHERE id = $1 AND workspace_id = $2 RETURNING id",
        [id, user.defaultWorkspaceId]
      );
      return res.rows.length > 0;
    });
    if (!deleted) {
      return NextResponse.json(
        { error: "Authorized asset not found or permission denied.", code: "NOT_FOUND" },
        { status: 404 }
      );
    }
    await recordAuditEvent({
      workspaceId: user.defaultWorkspaceId,
      actorId: user.id,
      action: "asset.deleted",
      resourceType: "authorized_asset",
      resourceId: id,
      ipAddress: getClientIp(req),
    });
    return NextResponse.json({ deleted: true });
  } catch (err) {
    return handleApiError(err);
  }
}
