import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { requireServerSession } from "@/lib/auth/session";
import { withUserRls } from "@/lib/db";
import { exportReportArtifact } from "@/lib/reports/generator";
import { enforceApiRateLimit, getClientIp, handleApiError } from "@/lib/api-helpers";
import { RATE_LIMIT_PROFILES } from "@/lib/security/rate-limiter";

export async function GET() {
  try {
    const user = await requireServerSession();
    const reports = await withUserRls(user.id, async (tx) => {
      const res = await tx.query(
        `SELECT r.id, r.case_id, r.investigation_id, r.title, r.scope_summary, r.created_at,
                (SELECT COUNT(*)::int FROM public.report_exports re WHERE re.report_id = r.id) AS exports_count
         FROM public.reports r
         WHERE r.workspace_id = $1
         ORDER BY r.created_at DESC
         LIMIT 50`,
        [user.defaultWorkspaceId]
      );
      return res.rows;
    });
    return NextResponse.json({ reports });
  } catch (err) {
    return handleApiError(err);
  }
}

export async function POST(req: NextRequest) {
  try {
    const user = await requireServerSession();
    const limited = await enforceApiRateLimit(
      `report:export:${user.id}`,
      RATE_LIMIT_PROFILES.reportExport
    );
    if (limited) return limited;

    const input = z
      .object({
        format: z.enum(["pdf", "json", "csv", "stix"]),
        investigationId: z.string().uuid().optional(),
        caseId: z.string().uuid().optional(),
        title: z.string().trim().max(200).optional(),
      })
      .refine((v) => Boolean(v.investigationId || v.caseId), {
        message: "Provide either investigationId or caseId.",
      })
      .parse(await req.json());

    const artifact = await exportReportArtifact({
      userId: user.id,
      userEmail: user.email,
      workspaceId: user.defaultWorkspaceId,
      format: input.format,
      investigationId: input.investigationId,
      caseId: input.caseId,
      title: input.title,
      ipAddress: getClientIp(req),
    });

    return new NextResponse(new Uint8Array(artifact.body), {
      status: 200,
      headers: {
        "Content-Type": artifact.contentType,
        "Content-Disposition": `attachment; filename="${artifact.fileName}"`,
        "X-Report-Id": artifact.reportId,
      },
    });
  } catch (err) {
    return handleApiError(err);
  }
}
