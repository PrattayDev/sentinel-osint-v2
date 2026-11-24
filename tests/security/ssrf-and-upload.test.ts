import { beforeEach, describe, expect, it } from "vitest";
import sharp from "sharp";
import { PDFDocument } from "pdf-lib";
import JSZip from "jszip";
import {
  isPublicRoutableIp,
  validateSafeUrlDestination,
  safeHttpInspect,
  SsrfBlockedError,
} from "@/lib/security/ssrf-guard";
import {
  detectSafeFileSignature,
  inspectAuthorizedUpload,
  revealRedactedFindingGeolocation,
  FileSecurityError,
  MAX_UPLOAD_BYTES,
} from "@/lib/media/forensics";
import { resetTestDatabase, withUserRls } from "@/lib/db";
import { registerUserAccount } from "@/lib/auth/session";

describe("SSRF, Cloud IMDS, IPv6 Translation & DNS-Rebinding Guard", () => {
  it("allows globally routable public IPv4 and IPv6 addresses", async () => {
    expect(isPublicRoutableIp("93.184.215.14").allowed).toBe(true);
    expect(isPublicRoutableIp("1.1.1.1").allowed).toBe(true);
    expect(isPublicRoutableIp("2606:4700:4700::1111").allowed).toBe(true);

    const dest = await validateSafeUrlDestination("https://example.com/security", async () => [
      { address: "93.184.215.14", family: 4 },
    ]);
    expect(dest.pinnedIp).toBe("93.184.215.14");
    expect(dest.port).toBe(443);
  });

  it("blocks localhost, RFC 1918 private ranges, CGNAT, Cloud IMDS, IPv4-mapped IPv6, NAT64, 6to4, non-HTTP schemes, and restricted ports", async () => {
    const blockedUrls = [
      "http://localhost/admin",
      "http://127.0.0.1/",
      "http://10.0.0.1/",
      "http://172.16.0.1/",
      "http://192.168.1.1/",
      "http://100.64.0.1/",
      "http://169.254.169.254/latest/meta-data/",
      "http://100.100.100.200/latest/meta-data/",
      "http://[::1]/",
      "http://[::ffff:127.0.0.1]/",
      "http://[::ffff:169.254.169.254]/",
      "http://[64:ff9b::a9fe:a9fe]/",
      "http://[2002:7f00:0001::1]/",
      "http://[fd00:ec2::254]/",
      "http://metadata.google.internal/computeMetadata/v1/",
      "http://internal-portal.corp/",
      "http://redis/",
      "http://2130706433/",
      "http://0x7f000001/",
      "file:///etc/passwd",
      "ftp://example.com/pub",
      "https://admin:secret@example.com/",
      "http://example.com:22/",
      "http://example.com:6379/",
    ];

    for (const url of blockedUrls) {
      await expect(
        validateSafeUrlDestination(url, async () => [{ address: "93.184.215.14", family: 4 }])
      ).rejects.toThrow(SsrfBlockedError);
    }
  });

  it("blocks DNS rebinding & round-robin responses that contain any private or metadata IP", async () => {
    await expect(
      validateSafeUrlDestination("https://rebind.attacker.example/hook", async () => [
        { address: "93.184.215.14", family: 4 },
        { address: "169.254.169.254", family: 4 },
      ])
    ).rejects.toThrow(/DNS_RESOLVED_RESTRICTED_IP|restricted IP/i);

    await expect(
      validateSafeUrlDestination("https://loopback-rebind.example/", async () => [
        { address: "127.0.0.1", family: 4 },
      ])
    ).rejects.toThrow(SsrfBlockedError);
  });

  it("enforces streaming byte limits and socket timeouts on live public HTTP inspection", async () => {
    await expect(
      safeHttpInspect("https://example.com", {
        maxBytes: 64,
        timeoutMs: 8_000,
      })
    ).rejects.toThrow(/exceed|RESPONSE_TOO_LARGE/i);

    await expect(
      safeHttpInspect("https://example.com", {
        timeoutMs: 1,
      })
    ).rejects.toThrow(/timed out|TIMEOUT/i);
  });
});

describe("Sandboxed File Upload Security, Metadata Redaction & Duplicate Forensics", () => {
  beforeEach(async () => {
    await resetTestDatabase();
  });

  it("rejects oversized files, Windows PE/MZ executables, ELF binaries, active SVG/HTML markup, and arbitrary ZIPs", () => {
    const oversized = Buffer.alloc(MAX_UPLOAD_BYTES + 10, 0x41);
    expect(() => detectSafeFileSignature(oversized, "huge.png")).toThrow(FileSecurityError);

    const mzExe = Buffer.from("4d5a90000300000004000000ffff0000", "hex");
    expect(() => detectSafeFileSignature(mzExe, "invoice.png")).toThrow(/PE\/MZ executable/i);

    const elfBin = Buffer.from("7f454c46020101000000000000000000", "hex");
    expect(() => detectSafeFileSignature(elfBin, "agent.pdf")).toThrow(/ELF executable/i);

    const svgXss = Buffer.from(
      `<svg xmlns="http://www.w3.org/2000/svg"><script>alert('xss')</script></svg>`,
      "utf8"
    );
    expect(() => detectSafeFileSignature(svgXss, "diagram.svg")).toThrow(/HTML, SVG/i);

    const rawZip = Buffer.from("504b0304140000000800", "hex");
    expect(() => detectSafeFileSignature(rawZip, "payload.zip")).toThrow(/ZIP archives/i);
    expect(() => detectSafeFileSignature(rawZip, "macro.docm")).toThrow(/macro-enabled/i);
  });

  it("processes PNG, PDF, and DOCX metadata safely, strips XSS strings, redacts EXIF GPS by default, and audits authorized GPS reveal", async () => {
    const { user } = await registerUserAccount({
      email: "forensics@sentinel.local",
      fullName: "Forensics Analyst",
      password: "StrongPassword123",
      acceptEthicalUse: true,
    });

    // 1. Valid JPEG with embedded EXIF GPS & XSS attempt in Software/Artist metadata
    const jpegWithGps = await sharp({
      create: {
        width: 32,
        height: 32,
        channels: 3,
        background: { r: 18, g: 120, b: 200 },
      },
    })
      .withExifMerge({
        IFD0: {
          Make: "Canon <script>alert(1)</script>",
          Model: "EOS-OSINT",
          Software: "Editor <img src=x onerror=alert(1)>",
        },
        IFD3: {
          GPSLatitudeRef: "N",
          GPSLatitude: "37/1 46/1 30/1",
          GPSLongitudeRef: "W",
          GPSLongitude: "122/1 25/1 10/1",
        },
      })
      .jpeg()
      .toBuffer();

    const imgResult = await inspectAuthorizedUpload({
      userId: user.id,
      workspaceId: user.defaultWorkspaceId,
      fileName: "evidence-photo.jpg",
      buffer: jpegWithGps,
      scopePurpose: "Verify EXIF sanitization and default GPS redaction",
    });

    expect(imgResult.fileKind).toBe("jpeg");
    expect(imgResult.dHash).toHaveLength(16);

    const exifFinding = imgResult.findings.find((f) => f.feature_code === "IMG-01")!;
    expect(String(exifFinding.title)).not.toContain("<script>");
    const exifAttrs = exifFinding.attributes as { exifFields: Record<string, unknown> };
    expect(JSON.stringify(exifAttrs.exifFields)).not.toMatch(/latitude|longitude/i);

    const gpsFinding = imgResult.findings.find((f) => f.feature_code === "IMG-09")!;
    expect(gpsFinding).toBeDefined();
    expect(gpsFinding.sensitivity).toBe("sensitive_redacted");
    expect((gpsFinding.attributes as Record<string, unknown>).locationRedacted).toBe(true);
    // Ensure raw coordinates are NOT in public attributes
    expect((gpsFinding.attributes as Record<string, unknown>).latitude).toBeUndefined();

    // Reveal without justification fails
    await expect(
      revealRedactedFindingGeolocation({
        userId: user.id,
        workspaceId: user.defaultWorkspaceId,
        findingId: String(gpsFinding.id),
        justification: "no",
      })
    ).rejects.toThrow(FileSecurityError);

    // Authorized reveal succeeds and logs audit event
    const revealed = await revealRedactedFindingGeolocation({
      userId: user.id,
      workspaceId: user.defaultWorkspaceId,
      findingId: String(gpsFinding.id),
      justification: "Authorized incident ticket INC-2026-8841 location verification",
    });
    expect(typeof revealed.latitude).toBe("number");
    expect(typeof revealed.longitude).toBe("number");

    const auditRows = await withUserRls(user.id, (tx) =>
      tx.query<{ action: string }>(
        "SELECT action FROM public.audit_events WHERE workspace_id = $1 AND action = 'finding.sensitive_geolocation_revealed'",
        [user.defaultWorkspaceId]
      )
    );
    expect(auditRows.rows.length).toBe(1);

    // Re-uploading identical image triggers IMG-10 duplicate match
    const duplicateCheck = await inspectAuthorizedUpload({
      userId: user.id,
      workspaceId: user.defaultWorkspaceId,
      fileName: "copy-evidence-photo.jpg",
      buffer: jpegWithGps,
      scopePurpose: "Duplicate verification",
    });
    const dupFinding = duplicateCheck.findings.find((f) => f.feature_code === "IMG-10")!;
    expect(
      ((dupFinding.attributes as Record<string, unknown>).exactMatchInvestigationIds as string[])
        .length
    ).toBeGreaterThanOrEqual(1);

    // 2. Safe PDF inspection (sanitizes metadata & detects structural indicators without executing JS)
    const pdfDoc = await PDFDocument.create();
    pdfDoc.addPage([200, 200]);
    pdfDoc.setTitle("Threat Advisory <script>evil()</script>");
    pdfDoc.setAuthor("CERT Analyst");
    const pdfBytes = Buffer.from(await pdfDoc.save());

    const pdfRes = await inspectAuthorizedUpload({
      userId: user.id,
      workspaceId: user.defaultWorkspaceId,
      fileName: "advisory.pdf",
      buffer: pdfBytes,
      scopePurpose: "PDF metadata check",
    });
    const pdfFinding = pdfRes.findings.find((f) => f.feature_code === "IMG-05")!;
    expect(String((pdfFinding.attributes as Record<string, unknown>).title)).toBe("Threat Advisory");
    expect(String((pdfFinding.attributes as Record<string, unknown>).author)).toBe("CERT Analyst");

    // 3. Safe DOCX OOXML inspection
    const zip = new JSZip();
    zip.file("[Content_Types].xml", `<?xml version="1.0" encoding="UTF-8"?><Types></Types>`);
    zip.file(
      "docProps/core.xml",
      `<?xml version="1.0" encoding="UTF-8"?><cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:title>IR Report</dc:title><dc:creator>SOC Team &lt;script&gt;bad()&lt;/script&gt;</dc:creator></cp:coreProperties>`
    );
    const docxBuf = await zip.generateAsync({ type: "nodebuffer" });

    const docxRes = await inspectAuthorizedUpload({
      userId: user.id,
      workspaceId: user.defaultWorkspaceId,
      fileName: "report.docx",
      buffer: docxBuf,
      scopePurpose: "DOCX metadata check",
    });
    const docxFinding = docxRes.findings.find((f) => f.feature_code === "IMG-06")!;
    expect((docxFinding.attributes as Record<string, unknown>).title).toBe("IR Report");
    expect(String((docxFinding.attributes as Record<string, unknown>).creator)).not.toContain("<script>");
  });
});
