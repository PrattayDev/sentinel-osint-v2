import { withServiceRoleDb, type SqlExecutor } from "@/lib/db";
import { logger } from "@/lib/logger";

export interface AuditEventInput {
  workspaceId?: string | null;
  actorId?: string | null;
  action: string;
  resourceType: string;
  resourceId?: string | null;
  ipAddress?: string | null;
  metadata?: Record<string, unknown>;
}

export async function recordAuditEvent(
  event: AuditEventInput,
  existingTx?: SqlExecutor
): Promise<void> {
  const insertFn = async (tx: SqlExecutor) => {
    await tx.query(
      `INSERT INTO public.audit_events
        (workspace_id, actor_id, action, resource_type, resource_id, ip_address, metadata)
       VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb)`,
      [
        event.workspaceId ?? null,
        event.actorId ?? null,
        event.action,
        event.resourceType,
        event.resourceId ?? null,
        event.ipAddress ?? null,
        JSON.stringify(event.metadata ?? {}),
      ]
    );
  };

  try {
    if (existingTx) {
      await insertFn(existingTx);
    } else {
      await withServiceRoleDb(insertFn);
    }
  } catch (err) {
    logger.error("Failed to persist audit event", {
      action: event.action,
      error: (err as Error).message,
    });
  }
}

export async function recordUsageEvent(
  input: {
    workspaceId: string;
    userId?: string | null;
    providerId: string;
    eventType: string;
    units?: number;
    status: string;
  },
  existingTx?: SqlExecutor
): Promise<void> {
  const insertFn = async (tx: SqlExecutor) => {
    await tx.query(
      `INSERT INTO public.usage_events
        (workspace_id, user_id, provider_id, event_type, units, status)
       VALUES ($1, $2, $3, $4, $5, $6)`,
      [
        input.workspaceId,
        input.userId ?? null,
        input.providerId,
        input.eventType,
        input.units ?? 1,
        input.status,
      ]
    );
  };

  try {
    if (existingTx) {
      await insertFn(existingTx);
    } else {
      await withServiceRoleDb(insertFn);
    }
  } catch (err) {
    logger.warn("Failed to persist usage event", {
      providerId: input.providerId,
      error: (err as Error).message,
    });
  }
}
