import { Parser } from "htmlparser2";

/**
 * Small readers for untrusted HTML and XML. They scan the text once without building a document
 * tree, so deeply nested or malformed input cannot use up time or memory.
 */

const MAX_VALUE_LENGTH = 4_000;
/** Real pages stay far below this. Stopping here keeps hostile input cheap. */
const MAX_DEPTH = 1_000;
const CHUNK_LENGTH = 4_096;

/** Feeds text in pieces, so parsing can stop as soon as the depth limit is passed. */
function parseBounded(text: string, parser: Parser, depth: () => number): void {
  for (let i = 0; i < text.length && depth() <= MAX_DEPTH; i += CHUNK_LENGTH) {
    parser.write(text.slice(i, i + CHUNK_LENGTH));
  }
  parser.end();
}

export interface HtmlMetadata {
  title: string;
  description: string;
  canonicalHref: string;
  generator: string;
}

export function readHtmlMetadata(html: string): HtmlMetadata {
  let depth = 0;
  let title: string | undefined;
  let inTitle = false;
  const found: Record<string, string | undefined> = {};
  const keepFirst = (key: string, value: string | undefined) => {
    if (value !== undefined) found[key] ??= value.slice(0, MAX_VALUE_LENGTH);
  };

  const parser = new Parser({
    onopentag(name, attributes) {
      depth++;
      if (name === "title" && title === undefined) {
        title = "";
        inTitle = true;
      } else if (name === "meta") {
        if (attributes.name === "description") keepFirst("description", attributes.content);
        if (attributes.property === "og:description") keepFirst("ogDescription", attributes.content);
        if (attributes.name === "generator") keepFirst("generator", attributes.content);
      } else if (name === "link" && attributes.rel === "canonical") {
        keepFirst("canonicalHref", attributes.href);
      }
    },
    ontext(text) {
      if (inTitle && title!.length < MAX_VALUE_LENGTH) title += text;
    },
    onclosetag(name) {
      depth--;
      if (name === "title") inTitle = false;
    },
  });
  parseBounded(html, parser, () => depth);

  return {
    title: (title ?? "").slice(0, MAX_VALUE_LENGTH),
    description: found.description ?? found.ogDescription ?? "",
    canonicalHref: found.canonicalHref ?? "",
    generator: found.generator ?? "",
  };
}

/** Returns the text of the first element with each name, ignoring namespace prefixes. */
export function readXmlElements<T extends string>(xml: string, names: readonly T[]): Record<T, string> {
  const values = Object.fromEntries(names.map((name) => [name, ""])) as Record<T, string>;
  const seen = new Set<string>();
  let depth = 0;
  let current: { name: T; depth: number } | null = null;

  const parser = new Parser(
    {
      onopentagname(rawName) {
        depth++;
        const name = rawName.slice(rawName.indexOf(":") + 1) as T;
        if (!current && names.includes(name) && !seen.has(name)) {
          seen.add(name);
          current = { name, depth };
        }
      },
      ontext(text) {
        if (current && values[current.name].length < MAX_VALUE_LENGTH) values[current.name] += text;
      },
      onclosetag() {
        if (current?.depth === depth) current = null;
        depth--;
      },
    },
    { xmlMode: true }
  );
  parseBounded(xml, parser, () => depth);
  return values;
}
