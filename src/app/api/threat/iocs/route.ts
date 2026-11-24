import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { requireServerSession } from "@/lib/auth/session";
import { withUserRls } from "@/lib/db";
import { sanitizeUntrustedText } from "@/lib/security/sanitize";
import { handleApiError } from "@/lib/api-helpers";

const iocSchema = z.object({
  indicatorType: z.enum([
    "ip",
    "domain",
    "url",
    "hash_sha256",
    "hash_sha1",
    "hash_md5",
    "email",
  ]),
  indicatorValue: z.string().trim().min(2).max(512),
  classification: z
    .enum(["malicious", "suspicious", "benign_infra", "informational", "false_positive"])
    .default("suspicious"),
  tags: z.array(z.string().trim().max(40)).max(12).default([]),
  sourceLabel: z.string().trim().max(120).default("Analyst Workspace IOC"),
  notes: z.string().trim().max(1000).default(""),
});

export async function GET() {
  try {
    const user = await requireServerSession();
    const iocs = await withUserRls(user.id, async (tx) => {
      const res = await tx.query(
        "SELECT * FROM public.ioc_entries WHERE workspace_id = $1 ORDER BY created_at DESC LIMIT 200",
        [user.defaultWorkspaceId]
      );
      return res.rows;
    });
    return NextResponse.json({ iocs });
  } catch (err) {
    return handleApiError(err);
  }
}

export async function POST(req: NextRequest) {
  try {
    const user = await requireServerSession();
    const input = iocSchema.parse(await req.json());

    const row = await withUserRls(user.id, async (tx) => {
      const res = await tx.query(
        `INSERT INTO public.ioc_entries
          (workspace_id, created_by, indicator_type, indicator_value, classification, tags, source_label, notes)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
         ON CONFLICT (workspace_id, indicator_type, indicator_value)
         DO UPDATE SET classification = EXCLUDED.classification, tags = EXCLUDED.tags, notes = EXCLUDED.notes
         RETURNING *`,
        [
          user.defaultWorkspaceId,
          user.id,
          input.indicatorType,
          sanitizeUntrustedText(input.indicatorValue, 512),
          input.classification,
          input.tags,
          sanitizeUntrustedText(input.sourceLabel, 120),
          sanitizeUntrustedText(input.notes, 1000),
        ]
      );
      return res.rows[0];
    });

    return NextResponse.json({ ioc: row }, { status: 201 });
  } catch (err) {
    return handleApiError(err);
  }
}

export async function DELETE(req: NextRequest) {
  try {
    const user = await requireServerSession();
    const id = z.string().uuid().parse(new URL(req.url).searchParams.get("id"));
    await withUserRls(user.id, async (tx) => {
      await tx.query("DELETE FROM public.ioc_entries WHERE id = $1 AND workspace_id = $2", [
        id,
        user.defaultWorkspaceId,
      ]);
    });
    return NextResponse.json({ deleted: true });
  } catch (err) {
    return handleApiError(err);
  }
}
