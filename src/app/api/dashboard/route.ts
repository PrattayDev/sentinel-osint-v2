import { NextResponse } from "next/server";
import { requireServerSession } from "@/lib/auth/session";
import { withUserRls } from "@/lib/db";
import { failInterruptedInvestigations } from "@/lib/engine/orchestrator";
import { getProviderCatalogSummary } from "@/lib/providers/registry";
import { getRuntimeSummary } from "@/lib/config/env";
import { handleApiError } from "@/lib/api-helpers";

export async function GET() {
  try {
    const user = await requireServerSession();
    const wsId = user.defaultWorkspaceId;

    const metrics = await withUserRls(user.id, async (tx) => {
      await failInterruptedInvestigations(tx, wsId);
      const [
        statusCounts,
        byType,
        recentFindings,
        savedCases,
        usageByProvider,
        recentAudit,
      ] = await Promise.all([
        tx.query<{ status: string; count: string }>(
          `SELECT status, COUNT(*)::text AS count
           FROM public.investigations
           WHERE workspace_id = $1
           GROUP BY status`,
          [wsId]
        ),
        tx.query<{ target_type: string; count: string }>(
          `SELECT target_type, COUNT(*)::text AS count
           FROM public.investigations
           WHERE workspace_id = $1
           GROUP BY target_type
           ORDER BY COUNT(*) DESC`,
          [wsId]
        ),
        tx.query<Record<string, unknown>>(
          `SELECT id, investigation_id, feature_code, module, category, title, severity, confidence, provider_id, observed_at, created_at
           FROM public.findings
           WHERE workspace_id = $1
           ORDER BY created_at DESC
           LIMIT 10`,
          [wsId]
        ),
        tx.query<Record<string, unknown>>(
          `SELECT id, title, status, updated_at, tags
           FROM public.cases
           WHERE workspace_id = $1
           ORDER BY updated_at DESC
           LIMIT 6`,
          [wsId]
        ),
        tx.query<{ provider_id: string; calls: string }>(
          `SELECT provider_id, SUM(units)::text AS calls
           FROM public.usage_events
           WHERE workspace_id = $1 AND created_at > NOW() - INTERVAL '24 hours'
           GROUP BY provider_id`,
          [wsId]
        ),
        tx.query<Record<string, unknown>>(
          `SELECT id, action, resource_type, resource_id, created_at, metadata
           FROM public.audit_events
           WHERE workspace_id = $1 OR actor_id = $2
           ORDER BY created_at DESC
           LIMIT 12`,
          [wsId, user.id]
        ),
      ]);

      const countMap: Record<string, number> = {};
      let total = 0;
      for (const r of statusCounts.rows) {
        const n = Number(r.count);
        countMap[r.status] = n;
        total += n;
      }

      return {
        totalInvestigations: total,
        activeJobs: (countMap["running"] ?? 0) + (countMap["queued"] ?? 0),
        completedInvestigations: countMap["completed"] ?? 0,
        failedAndPartialJobs:
          (countMap["failed"] ?? 0) + (countMap["partial"] ?? 0) + (countMap["cancelled"] ?? 0),
        investigationsByType: byType.rows.map((r) => ({
          type: r.target_type,
          count: Number(r.count),
        })),
        recentFindings: recentFindings.rows,
        savedCases: savedCases.rows,
        usageLast24h: usageByProvider.rows.map((u) => ({
          providerId: u.provider_id,
          calls24h: Number(u.calls),
        })),
        recentActivity: recentAudit.rows,
      };
    });

    const providers = getProviderCatalogSummary();

    return NextResponse.json({
      user,
      runtime: getRuntimeSummary(),
      metrics,
      providers,
    });
  } catch (err) {
    return handleApiError(err);
  }
}
