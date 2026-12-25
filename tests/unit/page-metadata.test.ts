import JSZip from "jszip";
import { describe, expect, it } from "vitest";
import { createSafeHttpProvider } from "@/lib/providers/adapters/safe-http";
import { inspectOoxmlSafe } from "@/lib/media/forensics";
import type { InvestigationContext } from "@/lib/providers/types";

const context = {
  investigationId: "i", workspaceId: "w", userId: "u", targetType: "url", rawInput: "https://example.com",
  canonicalTarget: "https://example.com/", scopePurpose: "test", externalConsentGranted: true,
} as InvestigationContext;

async function inspect(html: string) {
  const provider = createSafeHttpProvider(async (url) => ({
    finalUrl: url, finalPinnedIp: "93.184.216.34", statusCode: 200,
    headers: { "content-type": "text/html; charset=utf-8" }, body: Buffer.from(html),
    hops: [{ step: 1, url, pinnedIp: "93.184.216.34", statusCode: 200 }], elapsedMs: 1,
  }));
  const result = await provider.execute("https://example.com", context);
  const find = (code: string) => result.findings.find((f) => f.featureCode === code)?.attributes;
  return {
    status: result.status,
    page: find("WEB-10") as { title: string | null; description: string | null; canonicalLink: string | null },
    technologies: (find("WEB-11") as { technologies: string[] })?.technologies,
  };
}

async function officeMetadata(core: string, app?: string) {
  const zip = new JSZip();
  zip.file("[Content_Types].xml", "<Types/>");
  zip.file("docProps/core.xml", core);
  if (app) zip.file("docProps/app.xml", app);
  return inspectOoxmlSafe(await zip.generateAsync({ type: "nodebuffer" }));
}

describe("Web page metadata", () => {
  it("reads the title, description, canonical link and generator", async () => {
    const { page, technologies } = await inspect(`<!doctype html><html><head>
      <TITLE>News &amp; Views &#8212; ঢাকা</TITLE><title>Second</title>
      <meta name="description" content="Daily &quot;news&quot;"><meta property="og:description" content="OG">
      <link rel="stylesheet" href="/a.css"><link rel="canonical" href="https://example.com/news">
      <meta content="WordPress 6.5" name="generator"></head><body>Hi</body></html>`);
    expect(page).toEqual({
      title: "News & Views — ঢাকা",
      description: 'Daily "news"',
      canonicalLink: "https://example.com/news",
    });
    expect(technologies).toContain("Generator: WordPress 6.5");
  });

  it("falls back to the Open Graph description, and handles missing tags", async () => {
    expect((await inspect('<meta property="og:description" content="OG only"><p>x')).page.description).toBe("OG only");
    expect((await inspect("<p>No metadata</p>")).page).toEqual({ title: null, description: null, canonicalLink: null });
  });

  it("ignores tags inside comments, scripts and attributes", async () => {
    const { page } = await inspect(`<!-- <title>comment</title> --><script>"<title>script</title>"</script>
      <style><title>style</title></style><div data-x="<title>attr</title>"></div><title>Real</title>`);
    expect(page.title).toBe("Real");
  });

  it("removes HTML from the title and copes with unclosed tags", async () => {
    expect((await inspect("<title>Safe <script>alert(1)</script>title</title>")).page.title).toBe("Safe title");
    expect((await inspect("<html><head><meta name='description' content='D'><body><div><p>a<b>b")).page.description).toBe("D");
  });

  it.each([
    ["deeply nested tags", () => "<div>".repeat(200_000)],
    ["nested tags with wrong closing tags", () => "<a>".repeat(150_000) + "</b>".repeat(150_000)],
    ["a huge title of unclosed scripts", () => `<title>${"<script".repeat(140_000)}</title>`],
    ["many attributes", () => `<div ${"a=1 ".repeat(250_000)}>`],
  ])("handles a hostile page quickly: %s", async (_name, html) => {
    const body = `<title>Before</title>${html()}`.slice(0, 1_048_576);
    const started = performance.now();
    const { status, page } = await inspect(body);
    expect(performance.now() - started).toBeLessThan(3_000);
    expect(status).toBe("completed");
    expect(page.title).toBe("Before");
    const alone = performance.now();
    await inspect(html().slice(0, 1_048_576));
    expect(performance.now() - alone).toBeLessThan(3_000);
  });
});

describe("Office document metadata", () => {
  it("reads core and app properties with namespace prefixes and entities", async () => {
    const meta = await officeMetadata(
      `<?xml version="1.0"?><cp:coreProperties xmlns:cp="c" xmlns:dc="d" xmlns:dcterms="t">
        <dc:title>Q3 &amp; Q4 প্রতিবেদন</dc:title><dc:creator>A. Rahman</dc:creator><cp:lastModifiedBy>B</cp:lastModifiedBy>
        <dcterms:created>2026-01-02T03:04:05Z</dcterms:created><dcterms:modified>2026-02-03T04:05:06Z</dcterms:modified>
      </cp:coreProperties>`,
      `<Properties><Application>Microsoft Office Word</Application><Company>Example Ltd</Company></Properties>`
    );
    expect(meta).toMatchObject({
      title: "Q3 & Q4 প্রতিবেদন", creator: "A. Rahman", lastModifiedBy: "B",
      created: "2026-01-02T03:04:05Z", modified: "2026-02-03T04:05:06Z",
      application: "Microsoft Office Word", company: "Example Ltd",
    });
  });

  it("handles missing properties and hostile nesting", async () => {
    expect(await officeMetadata("<coreProperties><title/></coreProperties>")).toMatchObject({ title: null, creator: null });
    const started = performance.now();
    const meta = await officeMetadata(`<r><title>T</title>${"<a>".repeat(80_000)}${"</b>".repeat(60_000)}`);
    expect(performance.now() - started).toBeLessThan(3_000);
    expect(meta.title).toBe("T");
  });
});
