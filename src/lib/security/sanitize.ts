/**
 * Untrusted Provider Content Sanitization & URL Canonicalization
 */

// These use indexOf instead of patterns like /<[^>]+>/g, which take quadratic time on input such
// as a long run of "<": one hostile page title could block the server for minutes.

/** Removes <name ...>...</name> blocks, including their content. */
function stripBlocks(text: string, name: "script" | "style"): string {
  const open = new RegExp(`<${name}`, "gi");
  const close = new RegExp(`</${name}>`, "gi");
  let result = "";
  let position = 0;
  for (;;) {
    open.lastIndex = position;
    const start = open.exec(text);
    if (!start) break;
    const tagEnd = text.indexOf(">", open.lastIndex);
    if (tagEnd === -1) break;
    close.lastIndex = tagEnd + 1;
    if (!close.exec(text)) break;
    result += text.slice(position, start.index);
    position = close.lastIndex;
  }
  return result + text.slice(position);
}

function stripTags(text: string): string {
  let result = "";
  let position = 0;
  for (;;) {
    const start = text.indexOf("<", position);
    const end = start === -1 ? -1 : text.indexOf(">", start + 1);
    if (end === -1) return result + text.slice(position);
    if (end === start + 1) {
      result += text.slice(position, end); // "<>" is not a tag
      position = end;
    } else {
      result += text.slice(position, start);
      position = end + 1;
    }
  }
}

export function sanitizeUntrustedText(input: unknown, maxLength = 4096): string {
  if (input === null || input === undefined) return "";
  const raw = String(input);

  // Remove ASCII control characters except standard tabs and line breaks
  const withoutControls = raw.replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, "");

  // Strip script/style blocks and HTML tags from untrusted provider strings
  const withoutScripts = stripTags(
    stripBlocks(stripBlocks(withoutControls, "script"), "style")
  );

  const trimmed = withoutScripts.trim();
  return trimmed.length > maxLength ? `${trimmed.slice(0, maxLength)}…` : trimmed;
}

export function sanitizeAttributeValue(value: unknown, depth = 0): unknown {
  if (depth > 6) return "[MaxDepth]";
  if (value === null || value === undefined) return value;
  if (typeof value === "string") return sanitizeUntrustedText(value, 8192);
  if (typeof value === "number" || typeof value === "boolean") return value;
  if (Array.isArray(value)) {
    return value.slice(0, 200).map((item) => sanitizeAttributeValue(item, depth + 1));
  }
  if (typeof value === "object") {
    const clean: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (k === "__proto__" || k === "constructor" || k === "prototype") continue;
      clean[sanitizeUntrustedText(k, 128)] = sanitizeAttributeValue(v, depth + 1);
    }
    return clean;
  }
  return String(value);
}

const TRACKING_PARAMS = new Set([
  "utm_source",
  "utm_medium",
  "utm_campaign",
  "utm_term",
  "utm_content",
  "fbclid",
  "gclid",
  "mc_cid",
  "mc_eid",
  "ref",
]);

export function canonicalizeUrlForDedup(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl.trim());
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return "";
    }
    parsed.hash = "";
    parsed.hostname = parsed.hostname.toLowerCase().replace(/\.$/, "");
    for (const key of Array.from(parsed.searchParams.keys())) {
      if (TRACKING_PARAMS.has(key.toLowerCase())) {
        parsed.searchParams.delete(key);
      }
    }
    parsed.searchParams.sort();
    let result = parsed.toString();
    if (result.endsWith("/") && parsed.pathname === "/") {
      result = result.slice(0, -1);
    }
    return result;
  } catch {
    return rawUrl.trim();
  }
}

export function sanitizeExternalHref(rawUrl?: string | null): string | null {
  if (!rawUrl) return null;
  try {
    const parsed = new URL(rawUrl.trim());
    if (parsed.protocol === "http:" || parsed.protocol === "https:") {
      return parsed.toString();
    }
    return null;
  } catch {
    return null;
  }
}
