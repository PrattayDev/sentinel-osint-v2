import fs from "node:fs";
import path from "node:path";
import * as fontkit from "fontkit";
import {
  PDFHexString,
  PDFName,
  PDFOperator,
  StandardFonts,
  beginText,
  endText,
  popGraphicsState,
  pushGraphicsState,
  setFillingColor,
  setFontAndSize,
  setTextMatrix,
  showText,
  type Color,
  type PDFDocument,
  type PDFFont,
  type PDFPage,
  type PDFRef,
} from "pdf-lib";
import { logger } from "@/lib/logger";

/**
 * Text drawing for PDF reports. Built-in PDF fonts cover Western European text. Other supported
 * scripts are shaped with fontkit (Bangla letters join and change order) and embedded, containing
 * only the letters used. The original text is attached to each word, so copy and search work.
 */

export type TextStyle = "regular" | "bold" | "mono";

const FONT_DIR = path.join(process.cwd(), "node_modules", "@expo-google-fonts");
// Keep in step with outputFileTracingIncludes in next.config.ts
const FONT_FILES = {
  bengali: {
    regular: "noto-sans-bengali/400Regular/NotoSansBengali_400Regular.ttf",
    bold: "noto-sans-bengali/700Bold/NotoSansBengali_700Bold.ttf",
  },
  general: {
    regular: "noto-sans/400Regular/NotoSans_400Regular.ttf",
    bold: "noto-sans/700Bold/NotoSans_700Bold.ttf",
  },
} as const;

const loadedFonts = new Map<string, fontkit.Font | null>();

function loadFont(file: string): fontkit.Font | null {
  if (!loadedFonts.has(file)) {
    try {
      loadedFonts.set(file, fontkit.create(fs.readFileSync(path.join(FONT_DIR, file))) as fontkit.Font);
    } catch (err) {
      logger.error("Could not load report font", { file, error: (err as Error).message });
      loadedFonts.set(file, null);
    }
  }
  return loadedFonts.get(file)!;
}

/** One font embedded in one document, limited to the glyphs that were drawn. */
class EmbeddedFont {
  readonly ref: PDFRef;
  private readonly subset: fontkit.Subset;
  private readonly glyphs = new Map<number, fontkit.Glyph>();

  constructor(
    private readonly doc: PDFDocument,
    readonly font: fontkit.Font
  ) {
    this.ref = doc.context.nextRef();
    this.subset = font.createSubset();
  }

  get isUsed(): boolean {
    return this.glyphs.size > 0;
  }

  /** Returns the glyph's number inside the embedded font, as hex. */
  use(glyph: fontkit.Glyph): string {
    const id = this.subset.includeGlyph(glyph);
    this.glyphs.set(id, glyph);
    return id.toString(16).toUpperCase().padStart(4, "0");
  }

  /** Writes the font. Call once, after all text is drawn. */
  finish(): void {
    const { context } = this.doc;
    const { font } = this;
    const scale = 1000 / font.unitsPerEm;
    const tag = String.fromCharCode(...Array.from({ length: 6 }, (_, i) => 65 + ((this.ref.objectNumber >> (i * 2)) % 26)));
    const name = `${tag}+${font.postscriptName}`;
    const { minX, minY, maxX, maxY } = font.bbox;

    const descriptor = context.obj({
      Type: "FontDescriptor",
      FontName: name,
      Flags: 4,
      FontBBox: [minX, minY, maxX, maxY].map((n) => Math.round(n * scale)),
      ItalicAngle: 0,
      Ascent: Math.round(font.ascent * scale),
      Descent: Math.round(font.descent * scale),
      CapHeight: Math.round((font.capHeight || font.ascent) * scale),
      StemV: 80,
      FontFile2: context.register(context.flateStream(this.subset.encode())),
    });
    const ids = [...this.glyphs.keys()].sort((a, b) => a - b);
    const descendant = context.obj({
      Type: "Font",
      Subtype: "CIDFontType2",
      BaseFont: name,
      CIDSystemInfo: { Registry: PDFHexString.of("41646F6265"), Ordering: PDFHexString.of("4964656E74697479"), Supplement: 0 },
      FontDescriptor: context.register(descriptor),
      DW: 0,
      W: ids.flatMap((id) => [id, [Math.round(this.glyphs.get(id)!.advanceWidth * scale)]]),
      CIDToGIDMap: "Identity",
    });
    context.assign(
      this.ref,
      context.obj({
        Type: "Font",
        Subtype: "Type0",
        BaseFont: name,
        Encoding: "Identity-H",
        DescendantFonts: [context.register(descendant)],
        ToUnicode: context.register(context.flateStream(this.unicodeMap(ids))),
      })
    );
  }

  /** Letter mapping for viewers that ignore the original text attached to each word. */
  private unicodeMap(ids: number[]): string {
    const entries = ids
      .filter((id) => this.glyphs.get(id)!.codePoints.length > 0)
      .map((id) => {
        const text = String.fromCodePoint(...this.glyphs.get(id)!.codePoints);
        return `<${id.toString(16).padStart(4, "0")}> <${utf16Hex(text)}>`;
      });
    const blocks: string[] = [];
    for (let i = 0; i < entries.length; i += 100) {
      const block = entries.slice(i, i + 100);
      blocks.push(`${block.length} beginbfchar\n${block.join("\n")}\nendbfchar`);
    }
    return [
      "/CIDInit /ProcSet findresource begin",
      "12 dict begin",
      "begincmap",
      "/CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def",
      "/CMapName /Adobe-Identity-UCS def",
      "/CMapType 2 def",
      "1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange",
      ...blocks,
      "endcmap",
      "CMapName currentdict /CMap defineresource pop",
      "end",
      "end",
    ].join("\n");
  }
}

function utf16Hex(text: string): string {
  let hex = "";
  for (let i = 0; i < text.length; i++) {
    hex += text.charCodeAt(i).toString(16).toUpperCase().padStart(4, "0");
  }
  return hex;
}

/** Consecutive characters drawn with one font. */
type Run =
  | { text: string; width: number; builtIn: PDFFont }
  | { text: string; width: number; embedded: EmbeddedFont; layout: fontkit.GlyphRun };

const BENGALI = /[\u0964\u0965\u0980-\u09FF]/;
/** Marks and joiners that belong to the letter before them. */
const JOINS_PREVIOUS = /[\u200C\u200D\p{M}]/u;
const graphemes = new Intl.Segmenter("bn", { granularity: "grapheme" });

export class PdfTextWriter {
  /** True once a character had to be replaced because no font here can print it. */
  hasMissingCharacters = false;

  private readonly embedded = new Map<fontkit.Font, EmbeddedFont>();
  private readonly pageFonts = new WeakMap<PDFPage, Map<EmbeddedFont, PDFName>>();
  private readonly runCache = new Map<string, Run[]>();

  private constructor(
    private readonly doc: PDFDocument,
    private readonly builtIn: Record<TextStyle, PDFFont>,
    private readonly builtInCharacters: Set<number>
  ) {}

  static async create(doc: PDFDocument): Promise<PdfTextWriter> {
    const builtIn = {
      regular: await doc.embedFont(StandardFonts.Helvetica),
      bold: await doc.embedFont(StandardFonts.HelveticaBold),
      mono: await doc.embedFont(StandardFonts.Courier),
    };
    return new PdfTextWriter(doc, builtIn, new Set(builtIn.regular.getCharacterSet()));
  }

  /** Splits text into lines no wider than maxWidth. Never drops text: long words are broken. */
  wrap(text: string, style: TextStyle, size: number, maxWidth: number): string[] {
    const width = (s: string) => this.width(s, style, size);
    const space = width(" ");
    const lines: string[] = [];
    let current = "";
    let used = 0;
    const newLine = () => {
      if (current) lines.push(current);
      current = "";
      used = 0;
    };
    const append = (piece: string, pieceWidth: number) => {
      if (used + pieceWidth > maxWidth) newLine();
      current += piece;
      used += pieceWidth;
    };

    for (const word of clean(text).split(" ")) {
      const wordWidth = width(word);
      if (current && used + space + wordWidth <= maxWidth) {
        append(` ${word}`, space + wordWidth);
        continue;
      }
      newLine();
      if (wordWidth <= maxWidth) {
        append(word, wordWidth);
        continue;
      }
      // Break links after punctuation where possible, otherwise between whole letters
      for (const part of word.split(/(?<=[/?&=._-])/)) {
        const partWidth = width(part);
        if (partWidth <= maxWidth) {
          append(part, partWidth);
        } else {
          for (const { segment } of graphemes.segment(part)) append(segment, width(segment));
        }
      }
    }
    newLine();
    return lines.length > 0 ? lines : [""];
  }

  /** Cuts text to fit on one line, ending in "…". */
  truncate(text: string, style: TextStyle, size: number, maxWidth: number): string {
    const [first, ...rest] = this.wrap(text, style, size, maxWidth);
    if (rest.length === 0) return first;
    const letters = Array.from(graphemes.segment(first), (s) => s.segment);
    while (letters.length && this.width(`${letters.join("")}…`, style, size) > maxWidth) letters.pop();
    return `${letters.join("").trimEnd()}…`;
  }

  draw(
    page: PDFPage,
    text: string,
    options: { x: number; y: number; size: number; style: TextStyle; color: Color }
  ): void {
    const { y, size, color } = options;
    let x = options.x;
    for (const run of this.runs(clean(text), options.style)) {
      if ("builtIn" in run) {
        page.drawText(run.text, { x, y, size, font: run.builtIn, color });
      } else {
        const scale = size / run.embedded.font.unitsPerEm;
        const operators = [
          PDFOperator.of("BDC" as never, ["/Span", `<</ActualText <FEFF${utf16Hex(run.text)}>>>`]),
          pushGraphicsState(),
          setFillingColor(color),
          beginText(),
          setFontAndSize(this.fontName(page, run.embedded), size),
        ];
        let penX = x;
        run.layout.glyphs.forEach((glyph, i) => {
          const { xOffset, yOffset, xAdvance } = run.layout.positions[i];
          operators.push(
            setTextMatrix(1, 0, 0, 1, penX + xOffset * scale, y + yOffset * scale),
            showText(PDFHexString.of(run.embedded.use(glyph)))
          );
          penX += xAdvance * scale;
        });
        page.pushOperators(...operators, endText(), popGraphicsState(), PDFOperator.of("EMC" as never));
      }
      x += run.width * size;
    }
  }

  /** Writes the embedded fonts into the document. Call once, before saving. */
  finish(): void {
    for (const font of this.embedded.values()) if (font.isUsed) font.finish();
  }

  private width(text: string, style: TextStyle, size: number): number {
    return this.runs(text, style).reduce((sum, run) => sum + run.width, 0) * size;
  }

  private runs(text: string, style: TextStyle): Run[] {
    const key = `${style}:${text}`;
    let runs = this.runCache.get(key);
    if (!runs) {
      runs = this.split(text, style).map(({ text: part, font }): Run => {
        if (!font) {
          const builtIn = this.builtIn[style];
          return { text: part, width: builtIn.widthOfTextAtSize(part, 1), builtIn };
        }
        const layout = font.layout(part);
        let embedded = this.embedded.get(font);
        if (!embedded) this.embedded.set(font, (embedded = new EmbeddedFont(this.doc, font)));
        return { text: part, width: layout.advanceWidth / font.unitsPerEm, embedded, layout };
      });
      this.runCache.set(key, runs);
    }
    return runs;
  }

  /** Groups characters by the font that can print them. A null font means the built-in one. */
  private split(text: string, style: TextStyle): Array<{ text: string; font: fontkit.Font | null }> {
    const weight = style === "bold" ? "bold" : "regular";
    const parts: Array<{ text: string; font: fontkit.Font | null }> = [];
    for (const char of text) {
      const code = char.codePointAt(0)!;
      const previous = parts.at(-1);
      let font: fontkit.Font | null = null;
      let printed = char;
      if (JOINS_PREVIOUS.test(char) && previous?.font?.hasGlyphForCodePoint(code)) {
        font = previous.font;
      } else if (!this.builtInCharacters.has(code)) {
        font = loadFont(FONT_FILES[BENGALI.test(char) ? "bengali" : "general"][weight]);
        if (!font?.hasGlyphForCodePoint(code)) {
          font = null;
          printed = "?";
          this.hasMissingCharacters = true;
        }
      }
      if (previous && previous.font === font) previous.text += printed;
      else parts.push({ text: printed, font });
    }
    return parts;
  }

  private fontName(page: PDFPage, font: EmbeddedFont): PDFName {
    let names = this.pageFonts.get(page);
    if (!names) this.pageFonts.set(page, (names = new Map()));
    let name = names.get(font);
    if (!name) names.set(font, (name = page.node.newFontDictionary("Noto", font.ref)));
    return name;
  }
}

function clean(text: string): string {
  return text.replace(/[\s\p{Cc}]+/gu, " ").trim();
}
