import fs from "node:fs";
import { PDFArray, PDFDict, PDFDocument, PDFName, PDFRawStream, decodePDFRawStream } from "pdf-lib";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  renderPdfReportBuffer,
  type StructuredInvestigationReport,
} from "@/lib/reports/generator";

const NOW = "2026-12-26T00:00:00.000Z";
const NOTICE = "Some characters could not be printed";

function report(overrides: {
  title?: string;
  finding?: string;
  url?: string;
  relationships?: number;
}): StructuredInvestigationReport {
  return {
    reportMetadata: {
      reportId: "r1",
      title: overrides.title ?? "Report",
      generatedAt: NOW,
      generatedByEmail: "a@example.com",
      workspaceId: "w1",
      platform: "test",
    },
    investigationScope: { investigationIds: [], scopeStatements: ["Test"], authorizationConfirmed: true },
    targetSummary: [],
    providersUsed: [],
    findings: overrides.finding
      ? [
          {
            id: "f1", featureCode: "ORG-03", module: "organization", category: "c", title: "Finding",
            summary: overrides.finding, severity: "info", confidence: "high", sensitivity: "public",
            providerId: "gleif-lei", observedAt: NOW, queriedAt: NOW, evidenceSourceId: null,
          },
        ]
      : [],
    evidenceReferences: overrides.url
      ? [
          {
            id: "e1", providerId: "safe-http", sourceName: "s", sourceUrl: overrides.url,
            citationLabel: "Citation", contentHash: "ab".repeat(32), queriedAt: NOW, observedAt: NOW,
          },
        ]
      : [],
    relationshipAnalysis: Array.from({ length: overrides.relationships ?? 0 }, (_, i) => ({
      sourceType: "domain", sourceValue: `n${i}.example.com`, relationshipType: "resolves_to_ip",
      targetType: "ip", targetValue: "1.1.1.1", confidence: "high", verificationStatus: "automated",
      sourceProvider: "p", observedAt: NOW,
    })),
    timeline: [],
    confidenceAndLimitations: { epistemicNotice: "Notice", unconfiguredProviders: [], failedOrRateLimitedProviders: [] },
    conclusionsSupportedByEvidence: [],
  };
}

const utf16 = (hex: string) =>
  hex.match(/.{4}/g)!.map((h) => String.fromCharCode(parseInt(h, 16))).join("");

/** Reads the text a PDF viewer would copy, and where each piece is drawn. */
async function readPdf(bytes: Buffer) {
  const doc = await PDFDocument.load(bytes);
  const pieces: Array<{ text: string; x: number }> = [];
  const fonts = new Set<string>();
  for (const page of doc.getPages()) {
    const fontDict = page.node.Resources()?.lookupMaybe(PDFName.of("Font"), PDFDict);
    for (const key of fontDict?.keys() ?? []) {
      fonts.add(String(fontDict!.lookup(key, PDFDict).get(PDFName.of("BaseFont"))));
    }
    const contents = page.node.Contents();
    const streams = contents instanceof PDFArray ? contents.asArray().map((r) => doc.context.lookup(r)) : [contents];
    const source = streams
      .map((s) => Buffer.from(decodePDFRawStream(s as PDFRawStream).decode()).toString("latin1"))
      .join("\n");
    // Either a word with its original text attached, or plain Latin text
    const pattern =
      /ActualText <FEFF([0-9A-F]*)>[\s\S]*?1 0 0 1 (\S+) \S+ Tm[\s\S]*?EMC|1 0 0 1 (\S+) \S+ Tm[^<]*<([0-9A-F]*)> Tj/g;
    for (const m of source.matchAll(pattern)) {
      pieces.push(
        m[1] !== undefined
          ? { text: utf16(m[1]), x: Number(m[2]) }
          : { text: Buffer.from(m[4], "hex").toString("latin1"), x: Number(m[3]) }
      );
    }
  }
  return { text: pieces.map((p) => p.text).join(""), pieces, fonts: [...fonts].join(" "), pages: doc.getPageCount() };
}

const render = async (o: Parameters<typeof report>[0]) => readPdf(await renderPdfReportBuffer(report(o)));

describe("PDF reports", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("prints Bangla that can be copied and searched, also mixed with English", async () => {
    const summary = "গ্রামীণফোন লিমিটেড, ঢাকা (Grameenphone) রাষ্ট্র কর্তৃপক্ষ ১২৩৪।";
    const pdf = await render({ finding: summary, title: "প্রতিবেদন: বাংলাদেশ ব্যাংক" });
    for (const word of summary.split(" ")) expect(pdf.text).toContain(word);
    expect(pdf.text).toContain("প্রতিবেদন");
    expect(pdf.fonts).toMatch(/NotoSansBengali/);
    expect(pdf.text).not.toContain(NOTICE);
    expect(pdf.text).not.toContain("?");
  });

  it("prints Cyrillic, Greek and extended Latin names", async () => {
    const pdf = await render({ finding: "Газпром Ελλάδα Łódź Đặng" });
    for (const word of ["Газпром", "Ελλάδα", "Łódź", "Đặng"]) expect(pdf.text).toContain(word);
    expect(pdf.text).not.toContain(NOTICE);
  });

  it("prints long links and full hashes completely, inside the page margins", async () => {
    const url = `https://example.com/${"long-path/".repeat(30)}?q=${"x".repeat(300)}&end=1`;
    const pdf = await render({ url });
    expect(pdf.text).toContain(url);
    expect(pdf.text).toContain("ab".repeat(32));
    // Courier at 8pt is 4.8pt wide per character. The right margin is at 549pt
    for (const p of pdf.pieces.filter((p) => p.text.includes("x".repeat(40)))) {
      expect(p.x + p.text.length * 4.8).toBeLessThanOrEqual(550);
    }
  });

  it("wraps long Bangla text without losing or splitting joined letters", async () => {
    const word = "রাষ্ট্রক্ষ".repeat(40);
    const pdf = await render({ finding: word });
    expect(pdf.text).toContain(word);
    for (const p of pdf.pieces) expect(p.text).not.toMatch(/^[\u0981-\u0983\u09BC\u09BE-\u09CD]/);
  });

  it("keeps the full text of a title that does not fit the banner", async () => {
    const title = `Investigation of ${"averylongname ".repeat(12)}THE-END`;
    expect((await render({ title })).text).toContain("THE-END");
  });

  it("says so when characters or relationships are left out", async () => {
    const pdf = await render({ finding: "Company 公司 name", relationships: 45 });
    expect(pdf.text).toContain(NOTICE);
    expect(pdf.text).toContain("Company");
    expect(pdf.text).toMatch(/5 more relationships/);
    expect((await render({ relationships: 40 })).text).not.toMatch(/more relationships/);
  });

  it("keeps Latin-only reports small, without embedding fonts", async () => {
    const bytes = await renderPdfReportBuffer(report({ finding: "Plain café text — “quoted”" }));
    expect((await readPdf(bytes)).fonts).not.toMatch(/Noto/);
    expect(bytes.length).toBeLessThan(10_000);
  });

  it("still produces a report if the font files cannot be read", async () => {
    vi.resetModules();
    const read = fs.readFileSync;
    vi.spyOn(fs, "readFileSync").mockImplementation(((file: string, ...rest: []) => {
      if (String(file).endsWith(".ttf")) throw new Error("missing font");
      return read(file, ...rest);
    }) as typeof fs.readFileSync);
    const fresh = await import("@/lib/reports/generator");
    const pdf = await readPdf(await fresh.renderPdfReportBuffer(report({ finding: "ঢাকা office" })));
    expect(pdf.text).toContain("office");
    expect(pdf.text).toContain(NOTICE);
  });
});
