import crypto from "node:crypto";
import { PDFDocument, StandardFonts, rgb } from "pdf-lib";
import { withUserRls } from "@/lib/db";
import { serializeSafeCsv } from "@/lib/security/csv-safe";
import { sanitizeUntrustedText } from "@/lib/security/sanitize";
import { sha256Hex } from "@/lib/auth/crypto";
import { recordAuditEvent } from "@/lib/security/audit";
import { AppError } from "@/lib/api-helpers";
import { toSafeIsoTimestamp } from "@/lib/utils";

export type ReportFormat = "pdf" | "json" | "csv" | "stix" | "graph_svg";

export interface StructuredInvestigationReport {
  reportMetadata: {
    reportId: string;
    title: string;
    generatedAt: string;
    generatedByEmail: string;
    workspaceId: string;
    platform: string;
  };
  investigationScope: {
    investigationIds: string[];
    caseId?: string | null;
    scopeStatements: string[];
    authorizationConfirmed: boolean;
  };
  targetSummary: Array<{
    investigationId: string;
    targetType: string;
    targetValue: string;
    normalizedTarget: string;
    status: string;
    createdAt: string;
  }>;
  providersUsed: Array<{
    providerId: string;
    providerName: string;
    status: string;
    findingsCount: number;
    durationMs: number | null;
    queriedAt: string;
    errorMessage: string | null;
  }>;
  findings: Array<{
    id: string;
    featureCode: string;
    module: string;
    category: string;
    title: string;
    summary: string;
    severity: string;
    confidence: string;
    sensitivity: string;
    providerId: string;
    observedAt: string;
    queriedAt: string;
    evidenceSourceId: string | null;
  }>;
  evidenceReferences: Array<{
    id: string;
    providerId: string;
    sourceName: string;
    sourceUrl: string | null;
    citationLabel: string | null;
    contentHash: string | null;
    queriedAt: string;
    observedAt: string;
  }>;
  relationshipAnalysis: Array<{
    sourceType: string;
    sourceValue: string;
    relationshipType: string;
    targetType: string;
    targetValue: string;
    confidence: string;
    verificationStatus: string;
    sourceProvider: string;
    observedAt: string;
  }>;
  timeline: Array<{
    timestamp: string;
    eventType: string;
    description: string;
    source: string;
  }>;
  confidenceAndLimitations: {
    epistemicNotice: string;
    unconfiguredProviders: string[];
    failedOrRateLimitedProviders: Array<{ providerId: string; status: string; error: string | null }>;
  };
  conclusionsSupportedByEvidence: string[];
}

export async function buildAndPersistReport(params: {
  userId: string;
  userEmail: string;
  workspaceId: string;
  investigationId?: string;
  caseId?: string;
  title?: string;
}): Promise<StructuredInvestigationReport> {
  return withUserRls(params.userId, async (tx) => {
    let investigationIds: string[] = [];
    let caseScopeNotes = "";
    let defaultTitle = "Sentinel OSINT Intelligence Report";

    if (params.caseId) {
      const caseRes = await tx.query<{
        id: string;
        title: string;
        scope_notes: string;
        authorization_notes: string;
      }>("SELECT id, title, scope_notes, authorization_notes FROM public.cases WHERE id = $1 AND workspace_id = $2", [
        params.caseId,
        params.workspaceId,
      ]);
      if (caseRes.rows.length === 0) {
        throw new AppError("Case not found or access denied.", 404, "NOT_FOUND");
      }
      defaultTitle = `Case Report: ${caseRes.rows[0].title}`;
      caseScopeNotes = [caseRes.rows[0].scope_notes, caseRes.rows[0].authorization_notes]
        .filter(Boolean)
        .join(" — ");

      const linked = await tx.query<{ investigation_id: string }>(
        "SELECT investigation_id FROM public.case_investigations WHERE case_id = $1 AND workspace_id = $2",
        [params.caseId, params.workspaceId]
      );
      investigationIds = linked.rows.map((r) => r.investigation_id);
    } else if (params.investigationId) {
      investigationIds = [params.investigationId];
    } else {
      throw new AppError("Either investigationId or caseId is required to generate a report.", 400, "MISSING_TARGET");
    }

    const invRows =
      investigationIds.length > 0
        ? (
            await tx.query<{
              id: string;
              title: string;
              target_type: string;
              target_value: string;
              normalized_target: string;
              scope_purpose: string;
              authorization_confirmed: boolean;
              status: string;
              created_at: string;
            }>(
              "SELECT id, title, target_type, target_value, normalized_target, scope_purpose, authorization_confirmed, status, created_at FROM public.investigations WHERE id = ANY($1::uuid[]) AND workspace_id = $2 ORDER BY created_at ASC",
              [investigationIds, params.workspaceId]
            )
          ).rows
        : [];

    if (params.investigationId && invRows.length === 0) {
      throw new AppError("Investigation not found or access denied.", 404, "NOT_FOUND");
    }

    if (!params.caseId && invRows[0]) {
      defaultTitle = `Investigation Report: ${invRows[0].normalized_target}`;
    }

    const validInvIds = invRows.map((r) => r.id);

    const [provRows, findingRows, sourceRows, relRows] =
      validInvIds.length > 0
        ? await Promise.all([
            tx.query<{
              provider_id: string;
              provider_name: string;
              status: string;
              findings_count: number;
              duration_ms: number | null;
              queried_at: string;
              error_message: string | null;
            }>(
              "SELECT provider_id, provider_name, status, findings_count, duration_ms, queried_at, error_message FROM public.provider_executions WHERE investigation_id = ANY($1::uuid[]) AND workspace_id = $2 ORDER BY created_at ASC",
              [validInvIds, params.workspaceId]
            ),
            tx.query<{
              id: string;
              feature_code: string;
              module: string;
              category: string;
              title: string;
              summary: string;
              severity: string;
              confidence: string;
              sensitivity: string;
              provider_id: string;
              observed_at: string;
              queried_at: string;
              evidence_source_id: string | null;
            }>(
              // Note: Never select redacted_data into exported reports!
              "SELECT id, feature_code, module, category, title, summary, severity, confidence, sensitivity, provider_id, observed_at, queried_at, evidence_source_id FROM public.findings WHERE investigation_id = ANY($1::uuid[]) AND workspace_id = $2 ORDER BY created_at ASC",
              [validInvIds, params.workspaceId]
            ),
            tx.query<{
              id: string;
              provider_id: string;
              source_name: string;
              source_url: string | null;
              citation_label: string | null;
              content_hash: string | null;
              queried_at: string;
              observed_at: string;
            }>(
              "SELECT id, provider_id, source_name, source_url, citation_label, content_hash, queried_at, observed_at FROM public.evidence_sources WHERE investigation_id = ANY($1::uuid[]) AND workspace_id = $2 ORDER BY created_at ASC",
              [validInvIds, params.workspaceId]
            ),
            tx.query<{
              source_type: string;
              source_value: string;
              relationship_type: string;
              target_type: string;
              target_value: string;
              confidence: string;
              verification_status: string;
              source_provider: string;
              observed_at: string;
            }>(
              `SELECT se.entity_type AS source_type, se.canonical_value AS source_value,
                      r.relationship_type, te.entity_type AS target_type, te.canonical_value AS target_value,
                      r.confidence, r.verification_status, r.source_provider, r.observed_at
               FROM public.entity_relationships r
               JOIN public.entities se ON se.id = r.source_entity_id
               JOIN public.entities te ON te.id = r.target_entity_id
               WHERE r.workspace_id = $2 AND EXISTS (
                 SELECT 1 FROM public.investigation_relationships l
                 WHERE l.relationship_id = r.id AND l.investigation_id = ANY($1::uuid[])
               )`,
              [validInvIds, params.workspaceId]
            ),
          ])
        : [{ rows: [] }, { rows: [] }, { rows: [] }, { rows: [] }];

    const unconfigured = Array.from(
      new Set(
        provRows.rows.filter((p) => p.status === "not_configured").map((p) => p.provider_name)
      )
    );
    const failedOrLimited = provRows.rows
      .filter((p) => p.status === "failed" || p.status === "rate_limited")
      .map((p) => ({
        providerId: p.provider_id,
        status: p.status,
        error: p.error_message,
      }));

    const timeline = [
      ...invRows.map((i) => ({
        timestamp: toSafeIsoTimestamp(i.created_at),
        eventType: "investigation_started",
        description: `Initiated ${i.target_type} investigation for ${i.normalized_target}`,
        source: "Sentinel Engine",
      })),
      ...findingRows.rows.map((f) => ({
        timestamp: toSafeIsoTimestamp(f.observed_at),
        eventType: f.feature_code,
        description: f.title,
        source: f.provider_id,
      })),
    ].sort((a, b) => new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime());

    const confirmedCount = findingRows.rows.filter((f) => f.confidence === "confirmed").length;
    const highSev = findingRows.rows.filter((f) => f.severity === "high" || f.severity === "critical");

    const conclusions = [
      `Recorded ${findingRows.rows.length} normalized finding(s) (${confirmedCount} confirmed confidence) backed by ${sourceRows.rows.length} verifiable source citation(s).`,
      highSev.length > 0
        ? `${highSev.length} elevated-severity indicator(s) require defensive analyst review.`
        : "Zero high/critical severity threat detections were observed across completed providers.",
      unconfigured.length > 0
        ? `${unconfigured.length} optional API-key provider(s) were not configured and were NOT evaluated; absence of findings from unconfigured providers is not negative evidence.`
        : "All applicable configured providers executed.",
    ];

    const finalTitle = sanitizeUntrustedText(params.title?.trim() || defaultTitle, 200);
    const generatedAt = new Date().toISOString();

    const reportInsert = await tx.query<{ id: string }>(
      `INSERT INTO public.reports
        (workspace_id, created_by, case_id, investigation_id, title, scope_summary, report_payload)
       VALUES ($1, $2, $3, $4, $5, $6, '{}'::jsonb)
       RETURNING id`,
      [
        params.workspaceId,
        params.userId,
        params.caseId ?? null,
        params.investigationId ?? null,
        finalTitle,
        caseScopeNotes || invRows.map((i) => i.scope_purpose).join("; "),
      ]
    );
    const reportId = reportInsert.rows[0].id;

    const payload: StructuredInvestigationReport = {
      reportMetadata: {
        reportId,
        title: finalTitle,
        generatedAt,
        generatedByEmail: params.userEmail,
        workspaceId: params.workspaceId,
        platform: "Sentinel OSINT v1.0",
      },
      investigationScope: {
        investigationIds: validInvIds,
        caseId: params.caseId ?? null,
        scopeStatements: [
          ...(caseScopeNotes ? [caseScopeNotes] : []),
          ...invRows.map((i) => i.scope_purpose),
        ],
        authorizationConfirmed: invRows.every((i) => i.authorization_confirmed),
      },
      targetSummary: invRows.map((i) => ({
        investigationId: i.id,
        targetType: i.target_type,
        targetValue: i.target_value,
        normalizedTarget: i.normalized_target,
        status: i.status,
        createdAt: toSafeIsoTimestamp(i.created_at, generatedAt),
      })),
      providersUsed: provRows.rows.map((p) => ({
        providerId: p.provider_id,
        providerName: p.provider_name,
        status: p.status,
        findingsCount: p.findings_count,
        durationMs: p.duration_ms,
        queriedAt: toSafeIsoTimestamp(p.queried_at, generatedAt),
        errorMessage: p.error_message,
      })),
      findings: findingRows.rows.map((f) => ({
        id: f.id,
        featureCode: f.feature_code,
        module: f.module,
        category: f.category,
        title: f.title,
        summary: f.summary,
        severity: f.severity,
        confidence: f.confidence,
        sensitivity: f.sensitivity,
        providerId: f.provider_id,
        observedAt: toSafeIsoTimestamp(f.observed_at, generatedAt),
        queriedAt: toSafeIsoTimestamp(f.queried_at, generatedAt),
        evidenceSourceId: f.evidence_source_id,
      })),
      evidenceReferences: sourceRows.rows.map((s) => ({
        id: s.id,
        providerId: s.provider_id,
        sourceName: s.source_name,
        sourceUrl: s.source_url,
        citationLabel: s.citation_label,
        contentHash: s.content_hash,
        queriedAt: toSafeIsoTimestamp(s.queried_at, generatedAt),
        observedAt: toSafeIsoTimestamp(s.observed_at, generatedAt),
      })),
      relationshipAnalysis: relRows.rows.map((r) => ({
        sourceType: r.source_type,
        sourceValue: r.source_value,
        relationshipType: r.relationship_type,
        targetType: r.target_type,
        targetValue: r.target_value,
        confidence: r.confidence,
        verificationStatus: r.verification_status,
        sourceProvider: r.source_provider,
        observedAt: toSafeIsoTimestamp(r.observed_at, generatedAt),
      })),
      timeline,
      confidenceAndLimitations: {
        epistemicNotice:
          "Findings represent point-in-time public observations attributed to listed sources. Coincidental handle matches do not establish personal identity, GeoIP estimates do not establish physical person location, and failed/unconfigured checks are never reported as clean.",
        unconfiguredProviders: unconfigured,
        failedOrRateLimitedProviders: failedOrLimited,
      },
      conclusionsSupportedByEvidence: conclusions,
    };

    await tx.query("UPDATE public.reports SET report_payload = $1::jsonb WHERE id = $2", [
      JSON.stringify(payload),
      reportId,
    ]);

    return payload;
  });
}

function toAsciiSafePdfString(str: string): string {
  // Standard PDF WinAnsi fonts only render Latin-1 printable characters cleanly
  return str
    .replace(/[^\x20-\x7E\xA0-\xFF]/g, "?")
    .replace(/\s+/g, " ")
    .trim();
}

export async function renderPdfReportBuffer(report: StructuredInvestigationReport): Promise<Buffer> {
  const pdfDoc = await PDFDocument.create();
  pdfDoc.setTitle(toAsciiSafePdfString(report.reportMetadata.title));
  pdfDoc.setAuthor("Sentinel OSINT Platform");
  pdfDoc.setCreator("Sentinel OSINT Reporting Engine");

  const fontRegular = await pdfDoc.embedFont(StandardFonts.Helvetica);
  const fontBold = await pdfDoc.embedFont(StandardFonts.HelveticaBold);
  const fontMono = await pdfDoc.embedFont(StandardFonts.Courier);

  const pageWidth = 595.28; // A4
  const pageHeight = 841.89;
  const margin = 46;
  const contentWidth = pageWidth - margin * 2;

  let currentPage = pdfDoc.addPage([pageWidth, pageHeight]);
  let cursorY = pageHeight - margin;

  const ensureSpace = (neededHeight: number) => {
    if (cursorY - neededHeight < margin + 30) {
      currentPage = pdfDoc.addPage([pageWidth, pageHeight]);
      cursorY = pageHeight - margin;
    }
  };

  const wrapLines = (text: string, maxChars: number): string[] => {
    const clean = toAsciiSafePdfString(text);
    if (!clean) return [""];
    const words = clean.split(" ");
    const lines: string[] = [];
    let current = "";
    for (const w of words) {
      if ((current + " " + w).trim().length > maxChars) {
        if (current) lines.push(current);
        current = w.length > maxChars ? w.slice(0, maxChars) : w;
      } else {
        current = current ? `${current} ${w}` : w;
      }
    }
    if (current) lines.push(current);
    return lines;
  };

  const drawSectionHeading = (num: string, title: string) => {
    ensureSpace(34);
    cursorY -= 12;
    currentPage.drawRectangle({
      x: margin,
      y: cursorY - 4,
      width: contentWidth,
      height: 20,
      color: rgb(0.98, 0.94, 0.82),
    });
    currentPage.drawRectangle({
      x: margin,
      y: cursorY - 4,
      width: 4,
      height: 20,
      color: rgb(0.85, 0.47, 0.02),
    });
    currentPage.drawText(`${num}. ${toAsciiSafePdfString(title).toUpperCase()}`, {
      x: margin + 10,
      y: cursorY + 2,
      size: 10,
      font: fontBold,
      color: rgb(0.32, 0.19, 0.04),
    });
    cursorY -= 18;
  };

  const drawParagraph = (text: string, size = 9, bold = false, mono = false) => {
    const lines = wrapLines(text, mono ? 78 : 88);
    for (const line of lines) {
      ensureSpace(size + 5);
      currentPage.drawText(line, {
        x: margin,
        y: cursorY,
        size,
        font: mono ? fontMono : bold ? fontBold : fontRegular,
        color: rgb(0.14, 0.11, 0.08),
      });
      cursorY -= size + 4;
    }
  };

  // Header Banner (Warm Golden Espresso + Radiant Gold Accent)
  currentPage.drawRectangle({
    x: 0,
    y: pageHeight - 82,
    width: pageWidth,
    height: 82,
    color: rgb(0.15, 0.11, 0.07),
  });
  currentPage.drawRectangle({
    x: 0,
    y: pageHeight - 86,
    width: pageWidth,
    height: 4,
    color: rgb(0.96, 0.68, 0.12),
  });
  currentPage.drawText("SENTINEL OSINT // DEFENSIVE INTELLIGENCE REPORT", {
    x: margin,
    y: pageHeight - 34,
    size: 11,
    font: fontBold,
    color: rgb(0.98, 0.75, 0.15),
  });
  currentPage.drawText(toAsciiSafePdfString(report.reportMetadata.title).slice(0, 80), {
    x: margin,
    y: pageHeight - 54,
    size: 14,
    font: fontBold,
    color: rgb(0.99, 0.98, 0.94),
  });
  currentPage.drawText(
    `Report ID: ${report.reportMetadata.reportId} | Generated: ${report.reportMetadata.generatedAt}`,
    {
      x: margin,
      y: pageHeight - 70,
      size: 8,
      font: fontMono,
      color: rgb(0.84, 0.78, 0.66),
    }
  );
  cursorY = pageHeight - 104;

  // 1. Metadata & 2. Scope
  drawSectionHeading("1", "Report Metadata & Investigation Scope");
  drawParagraph(`Analyst: ${report.reportMetadata.generatedByEmail} | Workspace: ${report.reportMetadata.workspaceId}`);
  drawParagraph(`Authorized Scope: ${report.investigationScope.scopeStatements.join(" | ") || "N/A"}`);

  // 3. Target Summary
  drawSectionHeading("2", "Target Summary");
  for (const t of report.targetSummary) {
    drawParagraph(
      `[${t.targetType.toUpperCase()}] ${t.normalizedTarget} (Status: ${t.status}, Created: ${t.createdAt})`,
      9,
      true
    );
  }

  // 4. Providers Used & Incomplete Coverage
  drawSectionHeading("3", "Providers Executed & Coverage Status");
  for (const p of report.providersUsed) {
    drawParagraph(
      `${p.providerId.padEnd(22)} | Status: ${p.status.padEnd(14)} | Findings: ${String(p.findingsCount).padEnd(3)} | ${p.errorMessage ? `Note: ${p.errorMessage}` : "OK"}`,
      8,
      false,
      true
    );
  }

  // 5. Findings
  drawSectionHeading("4", "Normalized Intelligence Findings");
  for (const f of report.findings) {
    drawParagraph(
      `[${f.featureCode}] [${f.severity.toUpperCase()} / Conf: ${f.confidence}] ${f.title} (Source: ${f.providerId})`,
      9,
      true
    );
    drawParagraph(`   ${f.summary}`, 8.5);
  }

  // 6. Evidence References
  drawSectionHeading("5", "Verifiable Source Citations & Provenance");
  if (report.evidenceReferences.length === 0) {
    drawParagraph("Local deterministic evaluation only; no external URL citations recorded.");
  } else {
    for (const ref of report.evidenceReferences) {
      drawParagraph(
        `- [${ref.providerId}] ${ref.citationLabel || ref.sourceName} ${ref.sourceUrl ? `(${ref.sourceUrl})` : ""} | SHA256: ${(ref.contentHash ?? "N/A").slice(0, 24)}`,
        8,
        false,
        true
      );
    }
  }

  // 7. Relationship Analysis
  drawSectionHeading("6", "Entity Relationship Analysis");
  if (report.relationshipAnalysis.length === 0) {
    drawParagraph("No multi-entity graph edges extracted.");
  } else {
    for (const rel of report.relationshipAnalysis.slice(0, 40)) {
      drawParagraph(
        `${rel.sourceType}:${rel.sourceValue} --[${rel.relationshipType}]--> ${rel.targetType}:${rel.targetValue} (Conf: ${rel.confidence}, Status: ${rel.verificationStatus})`,
        8,
        false,
        true
      );
    }
  }

  // 8. Timeline, Limitations & Conclusions
  drawSectionHeading("7", "Confidence Limitations, Errors & Evidence-Backed Conclusions");
  drawParagraph(report.confidenceAndLimitations.epistemicNotice, 8.5);
  for (const c of report.conclusionsSupportedByEvidence) {
    drawParagraph(`* ${c}`, 9, true);
  }

  // Stamp page numbers across all pages
  const pages = pdfDoc.getPages();
  pages.forEach((p, idx) => {
    p.drawText(
      `Sentinel OSINT Confidential Investigation Artifact — Page ${idx + 1} of ${pages.length}`,
      {
        x: margin,
        y: 22,
        size: 8,
        font: fontRegular,
        color: rgb(0.45, 0.5, 0.58),
      }
    );
  });

  const pdfBytes = await pdfDoc.save();
  return Buffer.from(pdfBytes);
}

export function serializeReportAsSafeCsv(report: StructuredInvestigationReport): string {
  const headers = [
    "FindingID",
    "FeatureCode",
    "Module",
    "Category",
    "Severity",
    "Confidence",
    "ProviderID",
    "Title",
    "Summary",
    "ObservedAt",
    "QueriedAt",
  ];
  const rows = report.findings.map((f) => [
    f.id,
    f.featureCode,
    f.module,
    f.category,
    f.severity,
    f.confidence,
    f.providerId,
    f.title,
    f.summary,
    f.observedAt,
    f.queriedAt,
  ]);
  return serializeSafeCsv(headers, rows);
}

export function serializeReportAsStixBundle(report: StructuredInvestigationReport): string {
  const nowIso = new Date().toISOString();
  const objects: Array<Record<string, unknown>> = [];

  const identityId = `identity--${crypto.randomUUID()}`;
  objects.push({
    type: "identity",
    spec_version: "2.1",
    id: identityId,
    created: nowIso,
    modified: nowIso,
    name: "Sentinel OSINT Defensive Platform",
    identity_class: "system",
  });

  for (const t of report.targetSummary) {
    let pattern: string | null = null;
    if (t.targetType === "ip") {
      pattern = t.normalizedTarget.includes(":")
        ? `[ipv6-addr:value = '${t.normalizedTarget.replace(/'/g, "\\'")}']`
        : `[ipv4-addr:value = '${t.normalizedTarget.replace(/'/g, "\\'")}']`;
    } else if (t.targetType === "domain") {
      pattern = `[domain-name:value = '${t.normalizedTarget.replace(/'/g, "\\'")}']`;
    } else if (t.targetType === "url") {
      pattern = `[url:value = '${t.normalizedTarget.replace(/'/g, "\\'")}']`;
    } else if (t.targetType === "email") {
      pattern = `[email-addr:value = '${t.normalizedTarget.replace(/'/g, "\\'")}']`;
    } else if (t.targetType === "hash" || t.targetType === "file") {
      const algo =
        t.normalizedTarget.length === 32
          ? "MD5"
          : t.normalizedTarget.length === 40
            ? "SHA-1"
            : "SHA-256";
      pattern = `[file:hashes.'${algo}' = '${t.normalizedTarget}']`;
    }

    if (pattern) {
      objects.push({
        type: "indicator",
        spec_version: "2.1",
        id: `indicator--${crypto.randomUUID()}`,
        created_by_ref: identityId,
        created: t.createdAt,
        modified: nowIso,
        name: `${t.targetType.toUpperCase()}: ${t.normalizedTarget}`,
        description: `Exported from Sentinel OSINT report ${report.reportMetadata.reportId}`,
        pattern,
        pattern_type: "stix",
        valid_from: t.createdAt,
      });
    }
  }

  return JSON.stringify(
    {
      type: "bundle",
      id: `bundle--${crypto.randomUUID()}`,
      objects,
    },
    null,
    2
  );
}

export async function exportReportArtifact(params: {
  userId: string;
  userEmail: string;
  workspaceId: string;
  format: ReportFormat;
  investigationId?: string;
  caseId?: string;
  title?: string;
  ipAddress?: string;
}): Promise<{
  reportId: string;
  contentType: string;
  fileName: string;
  body: Buffer;
}> {
  const report = await buildAndPersistReport(params);
  let body: Buffer;
  let contentType: string;
  let ext: string;

  if (params.format === "pdf") {
    body = await renderPdfReportBuffer(report);
    contentType = "application/pdf";
    ext = "pdf";
  } else if (params.format === "csv") {
    body = Buffer.from(serializeReportAsSafeCsv(report), "utf8");
    contentType = "text/csv; charset=utf-8";
    ext = "csv";
  } else if (params.format === "stix") {
    body = Buffer.from(serializeReportAsStixBundle(report), "utf8");
    contentType = "application/stix+json; charset=utf-8";
    ext = "stix.json";
  } else {
    body = Buffer.from(JSON.stringify(report, null, 2), "utf8");
    contentType = "application/json; charset=utf-8";
    ext = "json";
  }

  const checksum = sha256Hex(body);
  await withUserRls(params.userId, async (tx) => {
    await tx.query(
      `INSERT INTO public.report_exports
        (report_id, workspace_id, exported_by, format, byte_size, checksum_sha256)
       VALUES ($1, $2, $3, $4, $5, $6)`,
      [
        report.reportMetadata.reportId,
        params.workspaceId,
        params.userId,
        params.format,
        body.length,
        checksum,
      ]
    );
  });

  await recordAuditEvent({
    workspaceId: params.workspaceId,
    actorId: params.userId,
    action: "report.exported",
    resourceType: "report",
    resourceId: report.reportMetadata.reportId,
    ipAddress: params.ipAddress,
    metadata: { format: params.format, byteSize: body.length, checksum },
  });

  return {
    reportId: report.reportMetadata.reportId,
    contentType,
    fileName: `sentinel-report-${report.reportMetadata.reportId.slice(0, 8)}.${ext}`,
    body,
  };
}
