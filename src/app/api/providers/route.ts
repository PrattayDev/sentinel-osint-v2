import { NextResponse } from "next/server";
import { requireServerSession } from "@/lib/auth/session";
import { withUserRls } from "@/lib/db";
import { getProviderCatalogSummary } from "@/lib/providers/registry";
import { getRuntimeSummary } from "@/lib/config/env";
import { handleApiError } from "@/lib/api-helpers";

export async function GET() {
  try {
    const user = await requireServerSession();
    const catalog = getProviderCatalogSummary();
    const usage = await withUserRls(user.id, async (tx) => {
      const res = await tx.query<{ provider_id: string; status: string; count: string }>(
        `SELECT provider_id, status, COUNT(*)::text AS count
         FROM public.provider_executions
         WHERE workspace_id = $1 AND created_at > NOW() - INTERVAL '24 hours'
         GROUP BY provider_id, status`,
        [user.defaultWorkspaceId]
      );
      return res.rows.map((r) => ({
        providerId: r.provider_id,
        status: r.status,
        count24h: Number(r.count),
      }));
    });

    return NextResponse.json({
      runtime: getRuntimeSummary(),
      providers: catalog,
      telemetry24h: usage,
    });
  } catch (err) {
    return handleApiError(err);
  }
}
