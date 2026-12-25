import pLimit from "p-limit";
import { z } from "zod";
import { withUserRls, type SqlExecutor } from "@/lib/db";
import { sanitizeAttributeValue, sanitizeUntrustedText } from "@/lib/security/sanitize";
import { checkSlidingWindowRateLimit } from "@/lib/security/rate-limiter";
import { recordAuditEvent, recordUsageEvent } from "@/lib/security/audit";
import { isRedisConfigured } from "@/lib/config/env";
import { AppError } from "@/lib/api-helpers";
import { logger } from "@/lib/logger";
import { toSafeIsoTimestamp } from "@/lib/utils";
import { canonicalizeTarget, detectTargetType } from "@/lib/providers/validators";
import { getProvidersForTargetType, ALL_OSINT_PROVIDERS } from "@/lib/providers/registry";
import type {
  ExtractedEntity,
  ExtractedRelationship,
  NormalizedFinding,
  OsintProvider,
  ProviderResult,
  SourceCitation,
  TargetType,
} from "@/lib/providers/types";

export const createInvestigationSchema = z.object({
  title: z.string().trim().max(200).optional(),
  targetType: z
    .enum(["email", "domain", "ip", "url", "username", "phone", "hash", "organization", "file"])
    .optional(),
  targetValue: z.string().trim().min(1, "Target indicator is required").max(2048),
  scopePurpose: z
    .string()
    .trim()
    .min(5, "Investigation scope & lawful purpose statement is required (min 5 chars)")
    .max(1000),
  authorizationConfirmed: z.literal(true, {
    errorMap: () => ({
      message: "You must confirm lawful authorization / public-source scope.",
    }),
  }),
  externalDisclosureAccepted: z.boolean().default(true),
  selectedProviderIds: z.array(z.string()).optional(),
  tags: z.array(z.string().trim().max(40)).max(15).optional(),
  caseId: z.string().uuid().optional(),
  extraOptions: z.record(z.unknown()).optional(),
});

export type CreateInvestigationInput = z.infer<typeof createInvestigationSchema>;

// Active in-flight job AbortControllers for real cancellation support
const activeJobControllers = new Map<string, AbortController>();

export function cancelRunningInvestigation(investigationId: string): boolean {
  const ctrl = activeJobControllers.get(investigationId);
  if (ctrl) {
    ctrl.abort();
    activeJobControllers.delete(investigationId);
    return true;
  }
  return false;
}

/**
 * Cancellation may be handled by a different server instance, which cannot reach this
 * instance's AbortController, so the database status is the source of truth.
 */
async function isCancelledInDatabase(userId: string, investigationId: string): Promise<boolean> {
  try {
    return await withUserRls(userId, async (tx) => {
      const res = await tx.query<{ status: string }>(
        "SELECT status FROM public.investigations WHERE id = $1",
        [investigationId]
      );
      return res.rows[0]?.status === "cancelled";
    });
  } catch (err) {
    logger.warn("Could not check investigation cancellation status", {
      investigationId,
      error: (err as Error).message,
    });
    return false;
  }
}

const TARGET_TYPE_TO_ENTITY_TYPE: Record<TargetType, ExtractedEntity["entityType"]> = {
  domain: "domain",
  ip: "ip",
  url: "url",
  email: "email",
  phone: "phone",
  username: "public_profile",
  hash: "file_hash",
  organization: "organization",
  file: "file_hash",
};

function synthesizeVerdictAndDefensiveSummary(
  targetType: TargetType,
  canonicalTarget: string,
  findings: NormalizedFinding[],
  providerResults: ProviderResult[]
): NormalizedFinding[] {
  const synthesized: NormalizedFinding[] = [];
  const nowIso = new Date().toISOString();

  // THR-09: Provider Verdict Comparison across Threat/Reputation adapters
  const verdictFindings = findings.filter(
    (f) => typeof f.attributes?.verdict === "string"
  );
  if (verdictFindings.length >= 1 && ["hash", "ip", "url", "domain"].includes(targetType)) {
    const matrix = verdictFindings.map((f) => ({
      providerId: f.providerId,
      featureCode: f.featureCode,
      verdict: f.attributes.verdict,
      confidence: f.confidence,
      severity: f.severity,
    }));
    const hasConflict =
      matrix.some((m) => String(m.verdict).includes("malicious") || String(m.verdict).includes("abuse")) &&
      matrix.some((m) => String(m.verdict).includes("no_") || String(m.verdict).includes("not_listed"));

    synthesized.push({
      providerId: "verdict-comparator",
      module: "threat",
      featureCode: "THR-09",
      category: "Multi-Provider Verdict Comparison",
      title: hasConflict
        ? `Divergent Provider Verdicts Observed (${matrix.length} source(s))`
        : `Provider Verdict Matrix (${matrix.length} reputation source(s))`,
      summary: hasConflict
        ? "Providers disagree on indicator disposition. Review individual confidence classifications and false-positive context before blocking."
        : `Compared ${matrix.length} reputation/feed verdict(s) for ${canonicalTarget}.`,
      severity: hasConflict ? "medium" : "info",
      confidence: "high",
      sensitivity: "public",
      attributes: {
        providerVerdicts: matrix,
        divergentSignals: hasConflict,
      },
      observedAt: nowIso,
      queriedAt: nowIso,
      dedupKey: `thr-09:${canonicalTarget}`,
    });
  }

  // THR-10: Deterministic Evidence-Based Defensive Summary
  const completedCount = providerResults.filter((r) => r.status === "completed" || r.status === "partial").length;
  const unconfiguredCount = providerResults.filter((r) => r.status === "not_configured").length;
  const failedCount = providerResults.filter((r) => r.status === "failed" || r.status === "rate_limited").length;
  const highSeverityCount = findings.filter((f) => f.severity === "high" || f.severity === "critical").length;

  synthesized.push({
    providerId: "defensive-posture",
    module: "threat",
    featureCode: "THR-10",
    category: "Defensive Investigation Summary",
    title:
      highSeverityCount > 0
        ? `Elevated Risk Indicators (${highSeverityCount} high/critical finding(s) across ${completedCount} active source(s))`
        : `Baseline Public Observation Summary (${findings.length} finding(s) from ${completedCount} active source(s))`,
    summary: `Coverage: ${completedCount} succeeded, ${failedCount} failed/rate-limited, ${unconfiguredCount} unconfigured API-key source(s). Conclusions remain strictly bounded by queried public telemetry.`,
    severity: highSeverityCount > 0 ? "high" : "info",
    confidence: completedCount >= 2 ? "high" : "medium",
    sensitivity: "public",
    attributes: {
      completedProviders: completedCount,
      failedOrRateLimitedProviders: failedCount,
      unconfiguredProviders: unconfiguredCount,
      highOrCriticalFindings: highSeverityCount,
    },
    observedAt: nowIso,
    queriedAt: nowIso,
    dedupKey: `thr-10:${canonicalTarget}`,
  });

  return synthesized;
}

/** Longer than any request may run (Vercel stops them at 5 minutes). */
const INTERRUPTED_AFTER_MINUTES = 10;

/**
 * Marks runs as failed when their server was killed before it could. Called when runs are read,
 * so it needs no scheduled job. If a slow run does finish later, its result replaces the status.
 */
export async function failInterruptedInvestigations(
  tx: SqlExecutor,
  workspaceId: string
): Promise<void> {
  const res = await tx.query<{ id: string }>(
    `UPDATE public.investigations SET status = 'failed', completed_at = NOW()
     WHERE workspace_id = $1 AND status = 'running'
       AND started_at < NOW() - $2::int * INTERVAL '1 minute'
     RETURNING id`,
    [workspaceId, INTERRUPTED_AFTER_MINUTES]
  );
  if (res.rows.length === 0) return;
  await tx.query(
    `UPDATE public.investigation_jobs
     SET status = 'failed', completed_at = NOW(), error_message = 'The server stopped before this run finished.'
     WHERE investigation_id = ANY($1::uuid[]) AND status = 'running'`,
    [res.rows.map((r) => r.id)]
  );
}

/** Records that a run stopped on an error. Leaves cancelled and finished runs unchanged. */
async function failInvestigation(userId: string, investigationId: string): Promise<void> {
  try {
    await withUserRls(userId, async (tx) => {
      await tx.query(
        "UPDATE public.investigations SET status = 'failed', completed_at = NOW() WHERE id = $1 AND status = 'running'",
        [investigationId]
      );
      await tx.query(
        `UPDATE public.investigation_jobs
         SET status = 'failed', completed_at = NOW(), error_message = 'A server error stopped this run.'
         WHERE investigation_id = $1 AND status = 'running'`,
        [investigationId]
      );
    });
  } catch (err) {
    logger.error("Could not mark investigation as failed", {
      investigationId,
      error: (err as Error).message,
    });
  }
}

interface InvestigationParams {
  userId: string;
  workspaceId: string;
  input: unknown;
  ipAddress?: string;
  providerOverrides?: OsintProvider<string>[];
}

export async function executeUniversalInvestigation(params: InvestigationParams) {
  const parsed = createInvestigationSchema.parse(params.input);
  const resolvedType: TargetType = parsed.targetType ?? detectTargetType(parsed.targetValue);
  const { canonical, metadata: targetMetadata } = canonicalizeTarget(
    resolvedType,
    parsed.targetValue
  );

  const candidateProviders =
    params.providerOverrides ?? getProvidersForTargetType(resolvedType);

  const selectedProviders = parsed.selectedProviderIds?.length
    ? candidateProviders.filter((p) => parsed.selectedProviderIds!.includes(p.id))
    : candidateProviders;

  const title =
    parsed.title?.trim() || `${resolvedType.toUpperCase()} Investigation: ${canonical}`;

  // 1. Create investigation, target, and job rows inside user RLS transaction
  const { investigationId, jobId } = await withUserRls(params.userId, async (tx) => {
    const invRes = await tx.query<{ id: string }>(
      `INSERT INTO public.investigations
        (workspace_id, created_by, title, target_type, target_value, normalized_target,
         scope_purpose, authorization_confirmed, external_disclosure_accepted,
         consented_providers, status, tags, started_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, 'running', $11, NOW())
       RETURNING id`,
      [
        params.workspaceId,
        params.userId,
        title,
        resolvedType,
        parsed.targetValue,
        canonical,
        parsed.scopePurpose,
        parsed.authorizationConfirmed,
        parsed.externalDisclosureAccepted,
        selectedProviders.map((p) => p.id),
        parsed.tags ?? [],
      ]
    );
    const invId = invRes.rows[0].id;

    await tx.query(
      `INSERT INTO public.investigation_targets
        (investigation_id, workspace_id, target_type, raw_input, canonical_value, metadata)
       VALUES ($1, $2, $3, $4, $5, $6::jsonb)`,
      [
        invId,
        params.workspaceId,
        resolvedType,
        parsed.targetValue,
        canonical,
        JSON.stringify(targetMetadata),
      ]
    );

    const jobRes = await tx.query<{ id: string }>(
      `INSERT INTO public.investigation_jobs
        (investigation_id, workspace_id, triggered_by, run_number, status, worker_mode, started_at)
       VALUES ($1, $2, $3, 1, 'running', $4, NOW())
       RETURNING id`,
      [
        invId,
        params.workspaceId,
        params.userId,
        isRedisConfigured() ? "redis_worker" : "inline",
      ]
    );

    if (parsed.caseId) {
      await tx.query(
        `INSERT INTO public.case_investigations (case_id, investigation_id, workspace_id, added_by)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (case_id, investigation_id) DO NOTHING`,
        [parsed.caseId, invId, params.workspaceId, params.userId]
      );
    }

    return { investigationId: invId, jobId: jobRes.rows[0].id };
  });

  try {
    return await runInvestigation(params, {
      parsed,
      resolvedType,
      canonical,
      targetMetadata,
      selectedProviders,
      investigationId,
      jobId,
    });
  } catch (err) {
    await failInvestigation(params.userId, investigationId);
    throw err;
  } finally {
    activeJobControllers.delete(investigationId);
  }
}

/** Runs the providers for an investigation that already exists, and saves the results. */
async function runInvestigation(
  params: InvestigationParams,
  created: {
    parsed: CreateInvestigationInput;
    resolvedType: TargetType;
    canonical: string;
    targetMetadata: Record<string, unknown>;
    selectedProviders: OsintProvider<string>[];
    investigationId: string;
    jobId: string;
  }
) {
  const { parsed, resolvedType, canonical, targetMetadata, selectedProviders, investigationId, jobId } =
    created;
  const abortController = new AbortController();
  activeJobControllers.set(investigationId, abortController);

  // 2. Check workspace local IOC database match (THR-05)
  const localIocMatches = await withUserRls(params.userId, async (tx) => {
    const res = await tx.query<{
      id: string;
      indicator_type: string;
      classification: string;
      tags: string[];
      source_label: string;
      notes: string;
      created_at: string;
    }>(
      `SELECT id, indicator_type, classification, tags, source_label, notes, created_at
       FROM public.ioc_entries
       WHERE workspace_id = $1 AND LOWER(indicator_value) = LOWER($2)`,
      [params.workspaceId, canonical]
    );
    return res.rows;
  });

  // 3. Execute consented/local providers concurrently with bounded concurrency (max 4)
  const concurrencyLimit = pLimit(4);
  let providerResults: ProviderResult[] = [];
  try {
    providerResults = await Promise.all(
      selectedProviders.map((provider) =>
        concurrencyLimit(async (): Promise<ProviderResult> => {
          const startedAt = Date.now();
          const nowIso = new Date().toISOString();

          if (
            !abortController.signal.aborted &&
            (await isCancelledInDatabase(params.userId, investigationId))
          ) {
            abortController.abort();
          }

          if (abortController.signal.aborted) {
            return {
              providerId: provider.id,
              providerName: provider.name,
              status: "failed",
              findings: [],
              entities: [],
              relationships: [],
              sources: [],
              observedAt: nowIso,
              queriedAt: nowIso,
              durationMs: 0,
              errors: [{ code: "CANCELLED", message: "Investigation cancelled by analyst." }],
              confidence: "unverified",
              sensitivity: "public",
            };
          }

          if (provider.isExternalSubmission && !parsed.externalDisclosureAccepted) {
            return {
              providerId: provider.id,
              providerName: provider.name,
              status: "not_configured",
              findings: [],
              entities: [],
              relationships: [],
              sources: [],
              observedAt: nowIso,
              queriedAt: nowIso,
              durationMs: 0,
              errors: [
                {
                  code: "EXTERNAL_SUBMISSION_DECLINED",
                  message: "Skipped external provider because analyst restricted lookup to local-only analysis.",
                },
              ],
              confidence: "unverified",
              sensitivity: "public",
            };
          }

          if (!provider.isConfigured()) {
            return {
              providerId: provider.id,
              providerName: provider.name,
              status: "not_configured",
              findings: [],
              entities: [],
              relationships: [],
              sources: [],
              observedAt: nowIso,
              queriedAt: nowIso,
              durationMs: 0,
              errors: [
                {
                  code: "NOT_CONFIGURED",
                  message: `Missing required API credential(s): ${provider.apiKeyEnvVars.join(", ")}.`,
                },
              ],
              confidence: "unverified",
              sensitivity: "public",
            };
          }

          // Per-provider rate limit check
          const rl = await checkSlidingWindowRateLimit(`provider:${provider.id}:${params.userId}`, 30, 60_000);
          if (!rl.allowed) {
            return {
              providerId: provider.id,
              providerName: provider.name,
              status: "rate_limited",
              findings: [],
              entities: [],
              relationships: [],
              sources: [],
              observedAt: nowIso,
              queriedAt: nowIso,
              durationMs: 0,
              rateLimit: { remaining: 0, resetAt: rl.resetAt.toISOString() },
              errors: [
                {
                  code: "LOCAL_PROVIDER_RATE_LIMIT",
                  message: `Per-provider rate limit reached; retry in ${rl.retryAfterSeconds}s.`,
                },
              ],
              confidence: "unverified",
              sensitivity: "public",
            };
          }

          try {
            const validatedInput = provider.validateInput(parsed.targetValue);
            const result = await provider.execute(validatedInput, {
              investigationId,
              workspaceId: params.workspaceId,
              userId: params.userId,
              targetType: resolvedType,
              rawInput: parsed.targetValue,
              canonicalTarget: canonical,
              scopePurpose: parsed.scopePurpose,
              externalConsentGranted: parsed.externalDisclosureAccepted,
              signal: abortController.signal,
              extraOptions: parsed.extraOptions,
            });

            await recordUsageEvent({
              workspaceId: params.workspaceId,
              userId: params.userId,
              providerId: provider.id,
              eventType: "provider_lookup",
              status: result.status,
            });

            return result;
          } catch (err) {
            await recordUsageEvent({
              workspaceId: params.workspaceId,
              userId: params.userId,
              providerId: provider.id,
              eventType: "provider_lookup",
              status: "failed",
            });
            return {
              providerId: provider.id,
              providerName: provider.name,
              status: "failed",
              findings: [],
              entities: [],
              relationships: [],
              sources: [],
              observedAt: nowIso,
              queriedAt: nowIso,
              durationMs: Date.now() - startedAt,
              errors: [
                {
                  code: "PROVIDER_UNHANDLED_EXCEPTION",
                  message: sanitizeUntrustedText((err as Error)?.message ?? "Provider execution failed", 300),
                },
              ],
              confidence: "unverified",
              sensitivity: "public",
            };
          }
        })
      )
    );
  } finally {
    activeJobControllers.delete(investigationId);
  }

  // 4. Deduplicate findings, sources, entities, and relationships
  const sourceMap = new Map<string, SourceCitation>();
  const findingMap = new Map<string, NormalizedFinding>();
  const entityMap = new Map<string, ExtractedEntity>();
  const relationshipList: ExtractedRelationship[] = [];

  // Always include root entity
  const rootEntityType = TARGET_TYPE_TO_ENTITY_TYPE[resolvedType];
  entityMap.set(`${rootEntityType}:${canonical}`, {
    entityType: rootEntityType,
    canonicalValue: canonical,
    label: canonical,
    confidence: "confirmed",
    attributes: targetMetadata,
  });

  // Include local workspace IOC match if found (THR-05)
  for (const ioc of localIocMatches) {
    const nowIso = new Date().toISOString();
    findingMap.set(`thr-05-local:${ioc.id}`, {
      providerId: "local-ioc-matcher",
      module: "threat",
      featureCode: "THR-05",
      category: "Known Workspace IOC Match",
      title: `Matched Workspace IOC (${ioc.classification.toUpperCase()}): ${canonical}`,
      summary: `Source: ${sanitizeUntrustedText(ioc.source_label, 120)} | Tags: ${(ioc.tags ?? []).join(", ") || "None"} | Notes: ${sanitizeUntrustedText(ioc.notes, 300)}`,
      severity: ioc.classification === "malicious" ? "critical" : ioc.classification === "suspicious" ? "high" : "info",
      confidence: "confirmed",
      sensitivity: "public",
      attributes: {
        iocId: ioc.id,
        classification: ioc.classification,
        tags: ioc.tags,
        verdict: ioc.classification,
      },
      observedAt: ioc.created_at,
      queriedAt: nowIso,
      dedupKey: `thr-05-local:${ioc.id}`,
    });
  }

  for (const res of providerResults) {
    for (const src of res.sources) {
      if (!sourceMap.has(src.key)) {
        sourceMap.set(src.key, src);
      }
    }
    for (const f of res.findings) {
      if (!findingMap.has(f.dedupKey)) {
        findingMap.set(f.dedupKey, {
          ...f,
          title: sanitizeUntrustedText(f.title, 400),
          summary: sanitizeUntrustedText(f.summary, 2000),
          attributes: sanitizeAttributeValue(f.attributes) as Record<string, unknown>,
        });
      }
    }
    for (const ent of res.entities) {
      const eKey = `${ent.entityType}:${ent.canonicalValue}`;
      if (!entityMap.has(eKey)) {
        entityMap.set(eKey, ent);
      }
    }
    for (const rel of res.relationships) {
      relationshipList.push({
        ...rel,
        metadata: { ...(rel.metadata ?? {}), providerId: res.providerId },
      });
    }
  }

  const synthesizedFindings = synthesizeVerdictAndDefensiveSummary(
    resolvedType,
    canonical,
    Array.from(findingMap.values()),
    providerResults
  );
  for (const sf of synthesizedFindings) {
    findingMap.set(sf.dedupKey, sf);
  }

  const allFindings = Array.from(findingMap.values());
  const allSources = Array.from(sourceMap.values());
  const allEntities = Array.from(entityMap.values());

  // Determine overall investigation status honestly
  const wasCancelled = abortController.signal.aborted;
  const completedProviders = providerResults.filter((r) => r.status === "completed" || r.status === "partial");
  const failedOrLimitedProviders = providerResults.filter(
    (r) => r.status === "failed" || r.status === "rate_limited"
  );

  let finalStatus: "completed" | "partial" | "cancelled" | "failed" = "completed";
  if (wasCancelled) {
    finalStatus = "cancelled";
  } else if (completedProviders.length === 0 && failedOrLimitedProviders.length > 0) {
    finalStatus = "failed";
  } else if (failedOrLimitedProviders.length > 0) {
    finalStatus = "partial";
  }

  // 5. Persist provider_executions, evidence_sources, findings, entities, and entity_relationships inside RLS
  const persistNowIso = new Date().toISOString();
  const persistedStatus = await withUserRls(params.userId, async (tx) => {
    const sourceKeyToDbId = new Map<string, string>();

    for (const src of allSources) {
      const ins = await tx.query<{ id: string }>(
        `INSERT INTO public.evidence_sources
          (workspace_id, investigation_id, provider_id, source_name, source_url, source_type,
           content_hash, queried_at, observed_at, citation_label)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
         RETURNING id`,
        [
          params.workspaceId,
          investigationId,
          src.providerId,
          sanitizeUntrustedText(src.sourceName, 200),
          src.sourceUrl ?? null,
          src.sourceType,
          src.contentHash ?? null,
          toSafeIsoTimestamp(src.queriedAt, persistNowIso),
          toSafeIsoTimestamp(src.observedAt, persistNowIso),
          sanitizeUntrustedText(src.citationLabel, 300),
        ]
      );
      sourceKeyToDbId.set(src.key, ins.rows[0].id);
    }

    for (const pr of providerResults) {
      const rlRem =
        typeof pr.rateLimit?.remaining === "number" && Number.isFinite(pr.rateLimit.remaining)
          ? Math.trunc(pr.rateLimit.remaining)
          : null;
      await tx.query(
        `INSERT INTO public.provider_executions
          (investigation_id, job_id, workspace_id, provider_id, provider_name, status,
           findings_count, duration_ms, rate_limit_remaining, rate_limit_reset_at,
           error_code, error_message, queried_at, observed_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)`,
        [
          investigationId,
          jobId,
          params.workspaceId,
          pr.providerId,
          pr.providerName,
          pr.status,
          pr.findings.length,
          pr.durationMs,
          rlRem,
          pr.rateLimit?.resetAt ? toSafeIsoTimestamp(pr.rateLimit.resetAt, persistNowIso) : null,
          pr.errors[0]?.code ?? null,
          pr.errors[0]?.message ?? null,
          toSafeIsoTimestamp(pr.queriedAt, persistNowIso),
          toSafeIsoTimestamp(pr.observedAt, persistNowIso),
        ]
      );
    }

    for (const f of allFindings) {
      const evId = f.sourceKey ? sourceKeyToDbId.get(f.sourceKey) ?? null : null;
      await tx.query(
        `INSERT INTO public.findings
          (workspace_id, investigation_id, evidence_source_id, provider_id, module, feature_code,
           category, title, summary, severity, confidence, sensitivity, redacted_data,
           attributes, dedup_key, observed_at, queried_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13::jsonb, $14::jsonb, $15, $16, $17)`,
        [
          params.workspaceId,
          investigationId,
          evId,
          f.providerId,
          f.module,
          f.featureCode,
          f.category,
          f.title,
          f.summary,
          f.severity,
          f.confidence,
          f.sensitivity,
          f.redactedData ? JSON.stringify(f.redactedData) : null,
          JSON.stringify(f.attributes),
          f.dedupKey,
          toSafeIsoTimestamp(f.observedAt, persistNowIso),
          toSafeIsoTimestamp(f.queriedAt, persistNowIso),
        ]
      );
    }

    const entityKeyToDbId = new Map<string, string>();
    for (const ent of allEntities) {
      const entRes = await tx.query<{ id: string }>(
        `INSERT INTO public.entities
          (workspace_id, investigation_id, entity_type, canonical_value, label, confidence, attributes, last_seen_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, NOW())
         ON CONFLICT (workspace_id, entity_type, canonical_value)
         DO UPDATE SET last_seen_at = NOW()
         RETURNING id`,
        [
          params.workspaceId,
          investigationId,
          ent.entityType,
          ent.canonicalValue,
          sanitizeUntrustedText(ent.label, 255),
          ent.confidence,
          JSON.stringify(sanitizeAttributeValue(ent.attributes ?? {})),
        ]
      );
      entityKeyToDbId.set(`${ent.entityType}:${ent.canonicalValue}`, entRes.rows[0].id);
    }

    const relationshipEvidence = new Map<string, string | null>();
    for (const rel of relationshipList) {
      let srcId = entityKeyToDbId.get(`${rel.sourceType}:${rel.sourceValue}`);
      if (!srcId) {
        const r = await tx.query<{ id: string }>(
          `INSERT INTO public.entities (workspace_id, investigation_id, entity_type, canonical_value, label, confidence)
           VALUES ($1, $2, $3, $4, $4, $5)
           ON CONFLICT (workspace_id, entity_type, canonical_value) DO UPDATE SET last_seen_at = NOW()
           RETURNING id`,
          [params.workspaceId, investigationId, rel.sourceType, rel.sourceValue, rel.confidence]
        );
        srcId = r.rows[0].id;
        entityKeyToDbId.set(`${rel.sourceType}:${rel.sourceValue}`, srcId);
      }
      let dstId = entityKeyToDbId.get(`${rel.targetType}:${rel.targetValue}`);
      if (!dstId) {
        const r = await tx.query<{ id: string }>(
          `INSERT INTO public.entities (workspace_id, investigation_id, entity_type, canonical_value, label, confidence)
           VALUES ($1, $2, $3, $4, $4, $5)
           ON CONFLICT (workspace_id, entity_type, canonical_value) DO UPDATE SET last_seen_at = NOW()
           RETURNING id`,
          [params.workspaceId, investigationId, rel.targetType, rel.targetValue, rel.confidence]
        );
        dstId = r.rows[0].id;
        entityKeyToDbId.set(`${rel.targetType}:${rel.targetValue}`, dstId);
      }

      const evId = rel.sourceKey ? sourceKeyToDbId.get(rel.sourceKey) ?? null : null;
      const provId = String((rel.metadata as Record<string, unknown>)?.providerId ?? "engine");

      const relRes = await tx.query<{ id: string }>(
        `INSERT INTO public.entity_relationships
          (workspace_id, investigation_id, source_entity_id, target_entity_id, relationship_type,
           source_provider, evidence_source_id, confidence, verification_status, observed_at, metadata)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11::jsonb)
         ON CONFLICT (workspace_id, source_entity_id, target_entity_id, relationship_type, source_provider)
         DO UPDATE SET observed_at = EXCLUDED.observed_at
         RETURNING id`,
        [
          params.workspaceId,
          investigationId,
          srcId,
          dstId,
          rel.relationshipType,
          provId,
          evId,
          rel.confidence,
          rel.verificationStatus ?? "automated",
          toSafeIsoTimestamp(rel.observedAt, persistNowIso),
          JSON.stringify(rel.metadata ?? {}),
        ]
      );
      const relId = relRes.rows[0].id;
      relationshipEvidence.set(relId, relationshipEvidence.get(relId) ?? evId);
    }

    // Entities and relationships are shared across the workspace; links record that this run saw them
    await tx.query(
      `INSERT INTO public.investigation_entities (investigation_id, entity_id, workspace_id)
       SELECT $1::uuid, entity_id, $2::uuid FROM unnest($3::uuid[]) AS entity_id
       ON CONFLICT DO NOTHING`,
      [investigationId, params.workspaceId, Array.from(new Set(entityKeyToDbId.values()))]
    );
    await tx.query(
      `INSERT INTO public.investigation_relationships
        (investigation_id, relationship_id, workspace_id, evidence_source_id)
       SELECT $1::uuid, relationship_id, $2::uuid, evidence_source_id
       FROM unnest($3::uuid[], $4::uuid[]) AS l(relationship_id, evidence_source_id)
       ON CONFLICT DO NOTHING`,
      [
        investigationId,
        params.workspaceId,
        Array.from(relationshipEvidence.keys()),
        Array.from(relationshipEvidence.values()),
      ]
    );

    const summaryStats = {
      findingsCount: allFindings.length,
      entitiesCount: entityKeyToDbId.size,
      relationshipsCount: relationshipList.length,
      sourcesCount: allSources.length,
      providersSucceeded: completedProviders.length,
      providersFailedOrRateLimited: failedOrLimitedProviders.length,
      providersNotConfigured: providerResults.filter((r) => r.status === "not_configured").length,
    };

    // A cancellation recorded while providers were running must not be overwritten
    const updated = await tx.query<{ status: string }>(
      `UPDATE public.investigations
       SET status = CASE WHEN status = 'cancelled' THEN status ELSE $1::text END,
           summary_stats = $2::jsonb,
           completed_at = COALESCE(completed_at, NOW())
       WHERE id = $3
       RETURNING status`,
      [finalStatus, JSON.stringify(summaryStats), investigationId]
    );

    await tx.query(
      `UPDATE public.investigation_jobs
       SET status = CASE WHEN status = 'cancelled' THEN status ELSE $1::text END,
           completed_at = COALESCE(completed_at, NOW())
       WHERE id = $2`,
      [finalStatus, jobId]
    );

    return updated.rows[0]?.status ?? finalStatus;
  });

  await recordAuditEvent({
    workspaceId: params.workspaceId,
    actorId: params.userId,
    action: "investigation.executed",
    resourceType: "investigation",
    resourceId: investigationId,
    ipAddress: params.ipAddress,
    metadata: {
      targetType: resolvedType,
      canonicalTarget: canonical,
      status: persistedStatus,
      findingsCount: allFindings.length,
    },
  });

  return getInvestigationDetails(params.userId, investigationId);
}

export async function getInvestigationDetails(userId: string, investigationId: string) {
  return withUserRls(userId, async (tx) => {
    const readInvestigation = () =>
      tx.query<Record<string, unknown>>("SELECT * FROM public.investigations WHERE id = $1", [
        investigationId,
      ]);
    let invRes = await readInvestigation();
    if (invRes.rows.length === 0) {
      return null;
    }
    if (invRes.rows[0].status === "running") {
      await failInterruptedInvestigations(tx, String(invRes.rows[0].workspace_id));
      invRes = await readInvestigation();
    }
    const [providersRes, findingsRes, sourcesRes, entitiesRes, relsRes] = await Promise.all([
      tx.query("SELECT * FROM public.provider_executions WHERE investigation_id = $1 ORDER BY created_at ASC", [investigationId]),
      tx.query(
        // Never select redacted_data here: it is only available through the audited reveal action
        `SELECT id, workspace_id, investigation_id, evidence_source_id, provider_id, module, feature_code,
                category, title, summary, severity, confidence, sensitivity, attributes, tags, bookmarked,
                dedup_key, observed_at, queried_at, created_at,
                (redacted_data IS NOT NULL) AS has_redacted_data
         FROM public.findings WHERE investigation_id = $1 ORDER BY created_at ASC`,
        [investigationId]
      ),
      tx.query("SELECT * FROM public.evidence_sources WHERE investigation_id = $1 ORDER BY created_at ASC", [investigationId]),
      tx.query(
        `SELECT e.* FROM public.investigation_entities l
         JOIN public.entities e ON e.id = l.entity_id
         WHERE l.investigation_id = $1 ORDER BY e.created_at ASC`,
        [investigationId]
      ),
      tx.query(
        `SELECT r.id, r.workspace_id, l.investigation_id, r.source_entity_id, r.target_entity_id,
                r.relationship_type, r.source_provider, l.evidence_source_id, r.confidence,
                r.verification_status, r.observed_at, r.metadata, r.created_at,
                se.canonical_value AS source_value, se.entity_type AS source_type, se.label AS source_label,
                te.canonical_value AS target_value, te.entity_type AS target_type, te.label AS target_label
         FROM public.investigation_relationships l
         JOIN public.entity_relationships r ON r.id = l.relationship_id
         JOIN public.entities se ON se.id = r.source_entity_id
         JOIN public.entities te ON te.id = r.target_entity_id
         WHERE l.investigation_id = $1`,
        [investigationId]
      ),
    ]);

    return {
      investigation: invRes.rows[0],
      providerExecutions: providersRes.rows,
      findings: findingsRes.rows,
      sources: sourcesRes.rows,
      entities: entitiesRes.rows,
      relationships: relsRes.rows,
    };
  });
}

export async function rerunInvestigation(userId: string, investigationId: string, ipAddress?: string) {
  const existing = await getInvestigationDetails(userId, investigationId);
  if (!existing) {
    throw new AppError("Investigation not found or access denied.", 404, "NOT_FOUND");
  }
  const inv = existing.investigation as {
    workspace_id: string;
    title: string;
    target_type: TargetType;
    target_value: string;
    scope_purpose: string;
    external_disclosure_accepted: boolean;
    consented_providers: string[];
    tags: string[];
  };

  if (inv.target_type === "file") {
    throw new AppError(
      "Uploaded media/document investigations cannot be re-run without re-uploading the file because raw evidence bytes are never stored on disk.",
      400,
      "UNSUPPORTED_RERUN"
    );
  }

  return executeUniversalInvestigation({
    userId,
    workspaceId: inv.workspace_id,
    ipAddress,
    input: {
      title: `${inv.title} (Re-run)`,
      targetType: inv.target_type,
      targetValue: inv.target_value,
      scopePurpose: inv.scope_purpose,
      authorizationConfirmed: true,
      externalDisclosureAccepted: inv.external_disclosure_accepted,
      selectedProviderIds: inv.consented_providers,
      tags: inv.tags,
    },
  });
}

export { ALL_OSINT_PROVIDERS };
