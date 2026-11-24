import { NextResponse } from "next/server";
import { withServiceRoleDb } from "@/lib/db";
import { getRuntimeSummary } from "@/lib/config/env";
import { getProviderCatalogSummary } from "@/lib/providers/registry";

export async function GET() {
  try {
    const dbCheck = await withServiceRoleDb(async (tx) => {
      const mig = await tx.query<{ count: string }>(
        "SELECT COUNT(*)::text AS count FROM public._sentinel_migrations"
      );
      return Number(mig.rows[0]?.count ?? 0);
    });

    const catalog = getProviderCatalogSummary();
    const availableCount = catalog.filter((c) => c.status === "available").length;
    const notConfiguredCount = catalog.filter((c) => c.status === "not_configured").length;

    return NextResponse.json({
      status: "ok",
      timestamp: new Date().toISOString(),
      runtime: getRuntimeSummary(),
      database: {
        connected: true,
        appliedMigrations: dbCheck,
        rlsEnforced: true,
      },
      providers: {
        total: catalog.length,
        available: availableCount,
        notConfigured: notConfiguredCount,
      },
    });
  } catch (err) {
    return NextResponse.json(
      {
        status: "degraded",
        timestamp: new Date().toISOString(),
        error: (err as Error).message,
      },
      { status: 503 }
    );
  }
}
