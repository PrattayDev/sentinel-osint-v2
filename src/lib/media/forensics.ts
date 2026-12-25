import crypto from "node:crypto";
import exifr from "exifr";
import sharp, { type Metadata } from "sharp";
import { PDFDocument } from "pdf-lib";
import JSZip from "jszip";
import * as cheerio from "cheerio";
import { sanitizeAttributeValue, sanitizeUntrustedText } from "@/lib/security/sanitize";
import { withUserRls } from "@/lib/db";
import { recordAuditEvent } from "@/lib/security/audit";
import { toSafeIsoTimestamp } from "@/lib/utils";
import type { NormalizedFinding } from "@/lib/providers/types";

export const MAX_UPLOAD_BYTES = 10 * 1024 * 1024; // 10 MiB hard limit
const MAX_OOXML_XML_BYTES = 512 * 1024; // 512 KiB zip-bomb guard per XML entry

export type DetectedFileKind = "jpeg" | "png" | "gif" | "webp" | "tiff" | "pdf" | "ooxml";

export class FileSecurityError extends Error {
  public readonly code: string;
  constructor(message: string, code = "UNSAFE_FILE") {
    super(message);
    this.name = "FileSecurityError";
    this.code = code;
  }
}

export function detectSafeFileSignature(buffer: Buffer, fileName = "upload"): DetectedFileKind {
  if (!buffer || buffer.length === 0) {
    throw new FileSecurityError("Uploaded file is empty.", "EMPTY_FILE");
  }
  if (buffer.length > MAX_UPLOAD_BYTES) {
    throw new FileSecurityError(
      `Uploaded file (${buffer.length} bytes) exceeds maximum limit of ${MAX_UPLOAD_BYTES} bytes (10 MiB).`,
      "FILE_TOO_LARGE"
    );
  }

  // Block executables and scripts immediately
  if (buffer.length >= 2 && buffer[0] === 0x4d && buffer[1] === 0x5a) {
    throw new FileSecurityError("Windows PE/MZ executable binaries are prohibited.", "EXECUTABLE_REJECTED");
  }
  if (
    buffer.length >= 4 &&
    buffer[0] === 0x7f &&
    buffer[1] === 0x45 &&
    buffer[2] === 0x4c &&
    buffer[3] === 0x46
  ) {
    throw new FileSecurityError("ELF executable binaries are prohibited.", "EXECUTABLE_REJECTED");
  }

  const headAscii = buffer.subarray(0, Math.min(256, buffer.length)).toString("utf8").trimStart();
  if (/^(<!doctype\s+html|<html|<svg|<\?xml[^>]*>[\s\S]*<svg|<script)/i.test(headAscii)) {
    throw new FileSecurityError(
      "HTML, SVG, and active script documents are rejected by upload security policy.",
      "ACTIVE_MARKUP_REJECTED"
    );
  }

  // JPEG: FF D8 FF
  if (buffer.length >= 3 && buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff) {
    return "jpeg";
  }
  // PNG: 89 50 4E 47 0D 0A 1A 0A
  if (
    buffer.length >= 8 &&
    buffer[0] === 0x89 &&
    buffer[1] === 0x50 &&
    buffer[2] === 0x4e &&
    buffer[3] === 0x47
  ) {
    return "png";
  }
  // GIF87a / GIF89a
  if (
    buffer.length >= 6 &&
    buffer[0] === 0x47 &&
    buffer[1] === 0x49 &&
    buffer[2] === 0x46 &&
    buffer[3] === 0x38
  ) {
    return "gif";
  }
  // WebP: RIFF....WEBP
  if (
    buffer.length >= 12 &&
    buffer.subarray(0, 4).toString("ascii") === "RIFF" &&
    buffer.subarray(8, 12).toString("ascii") === "WEBP"
  ) {
    return "webp";
  }
  // TIFF: II*\0 or MM\0*
  if (
    buffer.length >= 4 &&
    ((buffer[0] === 0x49 && buffer[1] === 0x49 && buffer[2] === 0x2a && buffer[3] === 0x00) ||
      (buffer[0] === 0x4d && buffer[1] === 0x4d && buffer[2] === 0x00 && buffer[3] === 0x2a))
  ) {
    return "tiff";
  }
  // PDF: %PDF-
  if (buffer.length >= 5 && buffer.subarray(0, 5).toString("ascii") === "%PDF-") {
    return "pdf";
  }
  // ZIP / OOXML (.docx, .xlsx, .pptx): PK\x03\x04
  if (
    buffer.length >= 4 &&
    buffer[0] === 0x50 &&
    buffer[1] === 0x4b &&
    buffer[2] === 0x03 &&
    buffer[3] === 0x04
  ) {
    const ext = fileName.toLowerCase();
    if (/\.(docx|xlsx|pptx)$/i.test(ext)) {
      return "ooxml";
    }
    throw new FileSecurityError(
      "Arbitrary ZIP archives and macro-enabled Office formats (.docm/.xlsm) are rejected. Only standard .docx, .xlsx, .pptx, PDF, and raster images are permitted.",
      "ARCHIVE_REJECTED"
    );
  }

  throw new FileSecurityError(
    "Unsupported or unrecognized binary file signature. Permitted formats: JPEG, PNG, WebP, GIF, TIFF, PDF, DOCX, XLSX, PPTX.",
    "UNSUPPORTED_FILE_SIGNATURE"
  );
}

export function computeCryptographicHashes(buffer: Buffer): {
  md5: string;
  sha1: string;
  sha256: string;
} {
  return {
    md5: crypto.createHash("md5").update(buffer).digest("hex"),
    sha1: crypto.createHash("sha1").update(buffer).digest("hex"),
    sha256: crypto.createHash("sha256").update(buffer).digest("hex"),
  };
}

export async function computePerceptualDHash(buffer: Buffer): Promise<string> {
  const { data } = await sharp(buffer, { limitInputPixels: 40_000_000 })
    .greyscale()
    .resize(9, 8, { fit: "fill" })
    .raw()
    .toBuffer({ resolveWithObject: true });

  let bits = "";
  for (let row = 0; row < 8; row++) {
    for (let col = 0; col < 8; col++) {
      const left = data[row * 9 + col];
      const right = data[row * 9 + col + 1];
      bits += left > right ? "1" : "0";
    }
  }
  let hex = "";
  for (let i = 0; i < 64; i += 4) {
    hex += parseInt(bits.slice(i, i + 4), 2).toString(16);
  }
  return hex;
}

export function hammingDistanceHex64(a: string, b: string): number {
  if (a.length !== 16 || b.length !== 16) return 64;
  let dist = 0;
  for (let i = 0; i < 16; i++) {
    let xor = (parseInt(a[i], 16) ^ parseInt(b[i], 16)) & 0x0f;
    while (xor > 0) {
      dist += xor & 1;
      xor >>= 1;
    }
  }
  return dist;
}

async function inspectPdfSafe(buffer: Buffer) {
  const rawLatin = buffer.toString("latin1");
  const hasJsIndicator = /\/(JS|JavaScript)\b/.test(rawLatin);
  const hasOpenAction = /\/(OpenAction|AA|Launch)\b/.test(rawLatin);
  const hasEmbeddedFiles = /\/EmbeddedFiles\b/.test(rawLatin);

  let doc: PDFDocument;
  try {
    doc = await PDFDocument.load(buffer, {
      ignoreEncryption: true,
      updateMetadata: false,
    });
  } catch {
    throw new FileSecurityError(
      "Malformed or corrupted PDF file cannot be safely parsed.",
      "CORRUPT_PDF"
    );
  }

  return {
    pageCount: doc.getPageCount(),
    title: sanitizeUntrustedText(doc.getTitle() ?? "", 300) || null,
    author: sanitizeUntrustedText(doc.getAuthor() ?? "", 200) || null,
    subject: sanitizeUntrustedText(doc.getSubject() ?? "", 300) || null,
    creator: sanitizeUntrustedText(doc.getCreator() ?? "", 200) || null,
    producer: sanitizeUntrustedText(doc.getProducer() ?? "", 200) || null,
    keywords: sanitizeUntrustedText(doc.getKeywords() ?? "", 300) || null,
    creationDate: doc.getCreationDate()?.toISOString() ?? null,
    modificationDate: doc.getModificationDate()?.toISOString() ?? null,
    structuralIndicators: {
      containsJavaScriptTokens: hasJsIndicator,
      containsAutomaticActions: hasOpenAction,
      containsEmbeddedFiles: hasEmbeddedFiles,
      scriptsExecuted: false,
    },
  };
}

async function inspectOoxmlSafe(buffer: Buffer) {
  let zip: JSZip;
  try {
    zip = await JSZip.loadAsync(buffer);
  } catch {
    throw new FileSecurityError(
      "Malformed or corrupted Office archive cannot be safely parsed.",
      "CORRUPT_OOXML"
    );
  }
  if (!zip.file("[Content_Types].xml")) {
    throw new FileSecurityError("Invalid OOXML document structure.", "INVALID_OOXML");
  }

  const containsVbaMacros = Object.keys(zip.files).some((name) =>
    /vbaProject\.bin$/i.test(name)
  );

  const readSafeXml = async (entryPath: string): Promise<string | null> => {
    const entry = zip.file(entryPath);
    if (!entry) return null;
    // Check ZIP header uncompressed size metadata before inflating if available
    const metaSize = (entry as unknown as { _data?: { uncompressedSize?: number } })._data
      ?.uncompressedSize;
    if (typeof metaSize === "number" && metaSize > MAX_OOXML_XML_BYTES) {
      throw new FileSecurityError(
        `OOXML metadata stream '${entryPath}' exceeded safe uncompressed limit.`,
        "ZIP_BOMB_DETECTED"
      );
    }
    const bytes = await entry.async("nodebuffer");
    if (bytes.length > MAX_OOXML_XML_BYTES) {
      throw new FileSecurityError(
        `OOXML metadata stream '${entryPath}' exceeded safe uncompressed limit.`,
        "ZIP_BOMB_DETECTED"
      );
    }
    return bytes.toString("utf8");
  };

  const coreXml = await readSafeXml("docProps/core.xml");
  const appXml = await readSafeXml("docProps/app.xml");

  const metadata: Record<string, string | boolean | null> = {
    title: null,
    creator: null,
    lastModifiedBy: null,
    created: null,
    modified: null,
    application: null,
    company: null,
    containsVbaMacros,
    macrosExecuted: false,
  };

  if (coreXml) {
    const $ = cheerio.load(coreXml, { xmlMode: true });
    metadata.title = sanitizeUntrustedText($("dc\\:title, title").first().text(), 300) || null;
    metadata.creator = sanitizeUntrustedText($("dc\\:creator, creator").first().text(), 200) || null;
    metadata.lastModifiedBy =
      sanitizeUntrustedText($("cp\\:lastModifiedBy, lastModifiedBy").first().text(), 200) || null;
    metadata.created =
      sanitizeUntrustedText($("dcterms\\:created, created").first().text(), 80) || null;
    metadata.modified =
      sanitizeUntrustedText($("dcterms\\:modified, modified").first().text(), 80) || null;
  }

  if (appXml) {
    const $ = cheerio.load(appXml, { xmlMode: true });
    metadata.application = sanitizeUntrustedText($("Application").first().text(), 200) || null;
    metadata.company = sanitizeUntrustedText($("Company").first().text(), 200) || null;
  }

  return metadata;
}

export async function inspectAuthorizedUpload(params: {
  userId: string;
  workspaceId: string;
  fileName: string;
  buffer: Buffer;
  scopePurpose: string;
  enableOcr?: boolean;
  ipAddress?: string;
}) {
  const safeFileName = sanitizeUntrustedText(params.fileName || "evidence-file", 180);
  const fileKind = detectSafeFileSignature(params.buffer, safeFileName);
  const hashes = computeCryptographicHashes(params.buffer);
  const nowIso = new Date().toISOString();

  const findings: NormalizedFinding[] = [];
  const isImage = ["jpeg", "png", "gif", "webp", "tiff"].includes(fileKind);

  // IMG-02: Cryptographic Hashes
  findings.push({
    providerId: "local-media-forensics",
    module: "media",
    featureCode: "IMG-02",
    category: "Cryptographic File Digests",
    title: `SHA-256: ${hashes.sha256.slice(0, 24)}… (${fileKind.toUpperCase()}, ${params.buffer.length.toLocaleString()} bytes)`,
    summary: `MD5: ${hashes.md5} | SHA-1: ${hashes.sha1} | SHA-256: ${hashes.sha256}. Computed locally with zero external file upload.`,
    severity: "info",
    confidence: "confirmed",
    sensitivity: "public",
    attributes: {
      fileName: safeFileName,
      detectedFormat: fileKind,
      byteSize: params.buffer.length,
      ...hashes,
    },
    observedAt: nowIso,
    queriedAt: nowIso,
    dedupKey: `img-02:${hashes.sha256}`,
  });

  let dHash: string | null = null;

  if (isImage) {
    let imgMeta: Metadata;
    try {
      imgMeta = await sharp(params.buffer, { limitInputPixels: 40_000_000 }).metadata();
      dHash = await computePerceptualDHash(params.buffer);
    } catch {
      throw new FileSecurityError(
        "Malformed, truncated, or oversized pixel-dimension image cannot be safely decoded.",
        "CORRUPT_IMAGE"
      );
    }

    // IMG-03: Perceptual Image Hash
    findings.push({
      providerId: "local-media-forensics",
      module: "media",
      featureCode: "IMG-03",
      category: "Perceptual Image Hashing (dHash)",
      title: `64-bit Perceptual dHash: ${dHash} (${imgMeta.width ?? "?"}x${imgMeta.height ?? "?"})`,
      summary: `Dimensions: ${imgMeta.width ?? "?"}x${imgMeta.height ?? "?"} px, Color space: ${imgMeta.space ?? "unknown"}. Used for workspace duplicate/recompression correlation.`,
      severity: "info",
      confidence: "confirmed",
      sensitivity: "public",
      attributes: {
        dHash,
        width: imgMeta.width ?? null,
        height: imgMeta.height ?? null,
        colorSpace: imgMeta.space ?? null,
        channels: imgMeta.channels ?? null,
      },
      observedAt: nowIso,
      queriedAt: nowIso,
      dedupKey: `img-03:${hashes.sha256}`,
    });

    // IMG-01 & IMG-09: EXIF Inspection with Default GPS Redaction
    let rawExif: Record<string, unknown> = {};
    try {
      const parsed = await exifr.parse(params.buffer, {
        tiff: true,
        exif: true,
        gps: true,
        xmp: true,
        iptc: true,
      });
      if (parsed && typeof parsed === "object") {
        rawExif = parsed as Record<string, unknown>;
      }
    } catch {
      rawExif = {};
    }

    const gpsLat = typeof rawExif.latitude === "number" ? rawExif.latitude : null;
    const gpsLon = typeof rawExif.longitude === "number" ? rawExif.longitude : null;
    const hasGps = gpsLat !== null && gpsLon !== null;

    // Strip sensitive GPS tags from public attributes by default!
    const redactedExifCopy: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(rawExif)) {
      if (/^(gps|latitude|longitude)/i.test(k)) continue;
      if (v instanceof Uint8Array || Buffer.isBuffer(v)) continue;
      redactedExifCopy[sanitizeUntrustedText(k, 80)] =
        v instanceof Date ? v.toISOString() : sanitizeAttributeValue(v);
    }

    const cameraMake = sanitizeUntrustedText(rawExif.Make ?? "", 80);
    const cameraModel = sanitizeUntrustedText(rawExif.Model ?? "", 80);
    const software = sanitizeUntrustedText(rawExif.Software ?? "", 100);

    findings.push({
      providerId: "local-media-forensics",
      module: "media",
      featureCode: "IMG-01",
      category: "Image EXIF / XMP / IPTC Metadata",
      title:
        Object.keys(redactedExifCopy).length > 0
          ? `EXIF Metadata: ${[cameraMake, cameraModel].filter(Boolean).join(" ") || `${Object.keys(redactedExifCopy).length} field(s)`}`
          : "No EXIF/XMP metadata headers present in image",
      summary:
        Object.keys(redactedExifCopy).length > 0
          ? `Software: ${software || "N/A"} | Extracted ${Object.keys(redactedExifCopy).length} non-location EXIF tags. Facial recognition is prohibited by policy.`
          : "Image contains no embedded EXIF tags (common when stripped by messaging or social platforms).",
      severity: "info",
      confidence: "confirmed",
      sensitivity: "public",
      attributes: {
        cameraMake: cameraMake || null,
        cameraModel: cameraModel || null,
        software: software || null,
        tagCount: Object.keys(redactedExifCopy).length,
        exifFields: redactedExifCopy,
        biometricFaceRecognitionPerformed: false,
      },
      observedAt: nowIso,
      queriedAt: nowIso,
      dedupKey: `img-01:${hashes.sha256}`,
    });

    if (hasGps) {
      findings.push({
        providerId: "local-media-forensics",
        module: "media",
        featureCode: "IMG-09",
        category: "Evidence Geolocation Metadata (Redacted by Default)",
        title: "Embedded EXIF GPS Coordinates Detected [REDACTED BY DEFAULT]",
        summary:
          "Sensitive GPS coordinates are present in EXIF headers and hidden by default to protect privacy. Authorized analysts may explicitly reveal coordinates (action is audit-logged).",
        severity: "medium",
        confidence: "confirmed",
        sensitivity: "sensitive_redacted",
        redactedData: {
          latitude: gpsLat,
          longitude: gpsLon,
          altitude: typeof rawExif.GPSAltitude === "number" ? rawExif.GPSAltitude : null,
        },
        attributes: {
          hasEmbeddedGps: true,
          locationRedacted: true,
          privacyNotice: "Explicit authorized reveal required to view raw latitude/longitude.",
        },
        observedAt: nowIso,
        queriedAt: nowIso,
        dedupKey: `img-09:${hashes.sha256}`,
      });
    }

    // IMG-07: Safe Analyst-Guided Reverse Image Workflow (Zero Silent Auto-Upload)
    findings.push({
      providerId: "reverse-image-workflow",
      module: "media",
      featureCode: "IMG-07",
      category: "Reverse Image Verification Workflow",
      title: "Zero-Auto-Upload Reverse Image Workflow Ready",
      summary:
        "Sentinel never silently uploads analyst files to third-party reverse-image engines. Use SHA-256/dHash matching locally or manually submit non-sensitive public images with explicit consent.",
      severity: "info",
      confidence: "confirmed",
      sensitivity: "public",
      attributes: {
        externalAutoUploadPerformed: false,
        manualSearchPortals: [
          { name: "Google Lens (Manual Upload)", url: "https://lens.google.com/" },
          { name: "TinEye (Manual Upload)", url: "https://tineye.com/" },
          { name: "Bing Visual Search (Manual Upload)", url: "https://www.bing.com/visualsearch" },
        ],
      },
      observedAt: nowIso,
      queriedAt: nowIso,
      dedupKey: `img-07:${hashes.sha256}`,
    });

    // IMG-04: Optional Local OCR via Tesseract.js
    if (params.enableOcr) {
      try {
        const Tesseract = await import("tesseract.js");
        const ocrResult = await Promise.race([
          Tesseract.recognize(params.buffer, "eng"),
          new Promise<never>((_, rej) =>
            setTimeout(() => rej(new Error("Local OCR timed out after 15s")), 15_000)
          ),
        ]);
        const extractedText = sanitizeUntrustedText(ocrResult.data?.text ?? "", 4000);
        findings.push({
          providerId: "local-media-forensics",
          module: "media",
          featureCode: "IMG-04",
          category: "Local Optical Character Recognition (OCR)",
          title: extractedText
            ? `OCR Extracted ${extractedText.length} character(s) (Confidence: ${Math.round(ocrResult.data?.confidence ?? 0)}%)`
            : "OCR completed: no legible printed text detected",
          summary: extractedText ? extractedText.slice(0, 500) : "Zero printed characters extracted.",
          severity: "info",
          confidence: (ocrResult.data?.confidence ?? 0) >= 75 ? "high" : "low",
          sensitivity: "public",
          attributes: {
            extractedText,
            ocrConfidence: ocrResult.data?.confidence ?? 0,
          },
          observedAt: nowIso,
          queriedAt: nowIso,
          dedupKey: `img-04:${hashes.sha256}`,
        });
      } catch (err) {
        findings.push({
          providerId: "local-media-forensics",
          module: "media",
          featureCode: "IMG-04",
          category: "Local Optical Character Recognition (OCR)",
          title: "Local OCR skipped or timed out",
          summary: sanitizeUntrustedText((err as Error).message, 300),
          severity: "low",
          confidence: "unverified",
          sensitivity: "public",
          attributes: { error: sanitizeUntrustedText((err as Error).message, 300) },
          observedAt: nowIso,
          queriedAt: nowIso,
          dedupKey: `img-04-err:${hashes.sha256}`,
        });
      }
    }
  } else if (fileKind === "pdf") {
    // IMG-05: Safe PDF Metadata Inspection
    const pdfMeta = await inspectPdfSafe(params.buffer);
    const hasActiveFlags =
      pdfMeta.structuralIndicators.containsJavaScriptTokens ||
      pdfMeta.structuralIndicators.containsAutomaticActions;

    findings.push({
      providerId: "local-media-forensics",
      module: "media",
      featureCode: "IMG-05",
      category: "PDF Document Metadata & Structural Safety",
      title: `PDF Metadata (${pdfMeta.pageCount} page(s))${pdfMeta.author ? ` — Author: ${pdfMeta.author}` : ""}`,
      summary: `Title: ${pdfMeta.title ?? "None"} | Producer: ${pdfMeta.producer ?? "None"} | Created: ${pdfMeta.creationDate ?? "N/A"} | Embedded JS Tokens: ${pdfMeta.structuralIndicators.containsJavaScriptTokens ? "FLAGGED (Not Executed)" : "None"}.`,
      severity: hasActiveFlags ? "high" : "info",
      confidence: "confirmed",
      sensitivity: "public",
      attributes: pdfMeta,
      observedAt: pdfMeta.modificationDate ?? pdfMeta.creationDate ?? nowIso,
      queriedAt: nowIso,
      dedupKey: `img-05:${hashes.sha256}`,
    });
  } else if (fileKind === "ooxml") {
    // IMG-06: Safe OOXML Document Metadata Inspection
    const docMeta = await inspectOoxmlSafe(params.buffer);
    findings.push({
      providerId: "local-media-forensics",
      module: "media",
      featureCode: "IMG-06",
      category: "Office Document Metadata (OOXML)",
      title: `Document Metadata: ${docMeta.title || safeFileName}${docMeta.creator ? ` (Creator: ${docMeta.creator})` : ""}`,
      summary: `Last Modified By: ${docMeta.lastModifiedBy ?? "N/A"} | App: ${docMeta.application ?? "N/A"} | Company: ${docMeta.company ?? "N/A"} | VBA Macro Binary: ${docMeta.containsVbaMacros ? "PRESENT (Blocked)" : "None"}.`,
      severity: docMeta.containsVbaMacros ? "high" : "info",
      confidence: "confirmed",
      sensitivity: "public",
      attributes: docMeta,
      observedAt: toSafeIsoTimestamp(docMeta.modified || docMeta.created, nowIso),
      queriedAt: nowIso,
      dedupKey: `img-06:${hashes.sha256}`,
    });
  }

  // IMG-10: Workspace Duplicate & Near-Duplicate Media Detection + Persist Investigation inside User RLS
  const persisted = await withUserRls(params.userId, async (tx) => {
    const priorMedia = await tx.query<{
      investigation_id: string;
      attributes: Record<string, unknown>;
    }>(
      `SELECT investigation_id, attributes
       FROM public.findings
       WHERE workspace_id = $1 AND feature_code IN ('IMG-02', 'IMG-03')
       ORDER BY created_at DESC
       LIMIT 200`,
      [params.workspaceId]
    );

    const exactMatches = new Set<string>();
    const perceptualMatches: Array<{ investigationId: string; hammingDistance: number }> = [];

    for (const row of priorMedia.rows) {
      if (row.attributes?.sha256 === hashes.sha256) {
        exactMatches.add(row.investigation_id);
      } else if (dHash && typeof row.attributes?.dHash === "string") {
        const dist = hammingDistanceHex64(dHash, row.attributes.dHash);
        if (dist <= 8) {
          perceptualMatches.push({
            investigationId: row.investigation_id,
            hammingDistance: dist,
          });
        }
      }
    }

    findings.push({
      providerId: "local-media-forensics",
      module: "media",
      featureCode: "IMG-10",
      category: "Workspace Duplicate Media Detection",
      title:
        exactMatches.size > 0 || perceptualMatches.length > 0
          ? `Duplicate/Similar Media Found (${exactMatches.size} exact, ${perceptualMatches.length} perceptual)`
          : "No prior exact or perceptual duplicate found in workspace",
      summary:
        exactMatches.size > 0 || perceptualMatches.length > 0
          ? `Matched ${exactMatches.size} identical SHA-256 upload(s) and ${perceptualMatches.length} perceptually similar image(s) (Hamming distance <= 8).`
          : "Unique within current workspace evidence corpus.",
      severity: "info",
      confidence: "confirmed",
      sensitivity: "public",
      attributes: {
        exactMatchInvestigationIds: Array.from(exactMatches),
        perceptualMatches: perceptualMatches.slice(0, 10),
      },
      observedAt: nowIso,
      queriedAt: nowIso,
      dedupKey: `img-10:${hashes.sha256}:${Date.now()}`,
    });

    const invRes = await tx.query<{ id: string }>(
      `INSERT INTO public.investigations
        (workspace_id, created_by, title, target_type, target_value, normalized_target,
         scope_purpose, authorization_confirmed, external_disclosure_accepted,
         consented_providers, status, summary_stats, started_at, completed_at)
       VALUES ($1, $2, $3, 'file', $4, $5, $6, true, false, ARRAY['local-media-forensics'], 'completed', $7::jsonb, NOW(), NOW())
       RETURNING id`,
      [
        params.workspaceId,
        params.userId,
        `Media Forensics: ${safeFileName}`,
        safeFileName,
        hashes.sha256,
        sanitizeUntrustedText(params.scopePurpose, 1000),
        JSON.stringify({
          findingsCount: findings.length,
          entitiesCount: 1,
          relationshipsCount: 0,
          sourcesCount: 1,
          providersSucceeded: 1,
          providersFailedOrRateLimited: 0,
          providersNotConfigured: 0,
        }),
      ]
    );
    const investigationId = invRes.rows[0].id;

    const srcRes = await tx.query<{ id: string }>(
      `INSERT INTO public.evidence_sources
        (workspace_id, investigation_id, provider_id, source_name, source_type,
         content_hash, queried_at, observed_at, citation_label)
       VALUES ($1, $2, 'local-media-forensics', $3, 'local_analysis', $4, NOW(), NOW(), $5)
       RETURNING id`,
      [
        params.workspaceId,
        investigationId,
        `Uploaded File (${safeFileName})`,
        hashes.sha256,
        `Local Forensic Digest SHA-256 ${hashes.sha256}`,
      ]
    );
    const evidenceSourceId = srcRes.rows[0].id;

    await tx.query(
      `INSERT INTO public.provider_executions
        (investigation_id, workspace_id, provider_id, provider_name, status, findings_count, duration_ms, queried_at, observed_at)
       VALUES ($1, $2, 'local-media-forensics', 'Local Sandboxed File Forensics', 'completed', $3, 15, NOW(), NOW())`,
      [investigationId, params.workspaceId, findings.length]
    );

    const insertedFindings: Array<Record<string, unknown>> = [];
    for (const f of findings) {
      const fRes = await tx.query<Record<string, unknown>>(
        `INSERT INTO public.findings
          (workspace_id, investigation_id, evidence_source_id, provider_id, module, feature_code,
           category, title, summary, severity, confidence, sensitivity, redacted_data,
           attributes, dedup_key, observed_at, queried_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13::jsonb, $14::jsonb, $15, $16, $17)
         RETURNING id, provider_id, module, feature_code, category, title, summary, severity, confidence, sensitivity, attributes, observed_at, queried_at`,
        [
          params.workspaceId,
          investigationId,
          evidenceSourceId,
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
          toSafeIsoTimestamp(f.observedAt, nowIso),
          toSafeIsoTimestamp(f.queriedAt, nowIso),
        ]
      );
      insertedFindings.push(fRes.rows[0]);
    }

    const entityRes = await tx.query<{ id: string }>(
      `INSERT INTO public.entities
        (workspace_id, investigation_id, entity_type, canonical_value, label, confidence, attributes)
       VALUES ($1, $2, 'file_hash', $3, $4, 'confirmed', $5::jsonb)
       ON CONFLICT (workspace_id, entity_type, canonical_value) DO UPDATE SET last_seen_at = NOW()
       RETURNING id`,
      [
        params.workspaceId,
        investigationId,
        hashes.sha256,
        `${safeFileName} (${hashes.sha256.slice(0, 12)}…)`,
        JSON.stringify({ fileName: safeFileName, fileKind, ...hashes, dHash }),
      ]
    );
    await tx.query(
      "INSERT INTO public.investigation_entities (investigation_id, entity_id, workspace_id) VALUES ($1, $2, $3)",
      [investigationId, entityRes.rows[0].id, params.workspaceId]
    );

    return { investigationId, findings: insertedFindings, hashes, fileKind, dHash };
  });

  await recordAuditEvent({
    workspaceId: params.workspaceId,
    actorId: params.userId,
    action: "media.inspected",
    resourceType: "investigation",
    resourceId: persisted.investigationId,
    ipAddress: params.ipAddress,
    metadata: { fileName: safeFileName, fileKind, sha256: hashes.sha256 },
  });

  return persisted;
}

export async function revealRedactedFindingGeolocation(params: {
  userId: string;
  workspaceId: string;
  findingId: string;
  justification: string;
  ipAddress?: string;
}) {
  if (!params.justification || params.justification.trim().length < 5) {
    throw new FileSecurityError(
      "Authorized justification is required before revealing redacted geolocation metadata.",
      "JUSTIFICATION_REQUIRED"
    );
  }

  const data = await withUserRls(params.userId, async (tx) => {
    const res = await tx.query<{
      id: string;
      redacted_data: Record<string, unknown> | null;
      workspace_id: string;
    }>(
      "SELECT id, redacted_data, workspace_id FROM public.findings WHERE id = $1 AND workspace_id = $2",
      [params.findingId, params.workspaceId]
    );
    if (res.rows.length === 0 || !res.rows[0].redacted_data) {
      throw new FileSecurityError("Finding not found or has no redacted geolocation payload.", "NOT_FOUND");
    }
    return res.rows[0].redacted_data;
  });

  await recordAuditEvent({
    workspaceId: params.workspaceId,
    actorId: params.userId,
    action: "finding.sensitive_geolocation_revealed",
    resourceType: "finding",
    resourceId: params.findingId,
    ipAddress: params.ipAddress,
    metadata: { justification: sanitizeUntrustedText(params.justification, 300) },
  });

  return data;
}
