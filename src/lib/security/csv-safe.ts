/**
 * Spreadsheet Formula Injection Neutralizer & RFC 4180 CSV Serializer
 *
 * Defends Excel, LibreOffice Calc, and Google Sheets users opening exported OSINT
 * reports against CSV formula injection (`=CMD(...)`, `+SUM(...)`, `-2+3`, `@SUM(...)`,
 * leading tabs, carriage returns, or newlines).
 */

const FORMULA_TRIGGER_CHARS = new Set(["=", "+", "-", "@", "\t", "\r", "\n", "|"]);

export function sanitizeCsvCell(value: unknown): string {
  if (value === null || value === undefined) return "";
  let str: string;
  if (typeof value === "object") {
    str = JSON.stringify(value);
  } else {
    str = String(value);
  }

  // Strip null bytes
  str = str.replace(/\0/g, "");

  // Check both raw first character and first non-whitespace character
  const trimmedLeading = str.replace(/^[ ]+/, "");
  if (
    (str.length > 0 && FORMULA_TRIGGER_CHARS.has(str[0])) ||
    (trimmedLeading.length > 0 && FORMULA_TRIGGER_CHARS.has(trimmedLeading[0]))
  ) {
    str = `'${str}`;
  }

  // Escape embedded double-quotes and always quote if needed
  const escaped = str.replace(/"/g, '""');
  if (/[",\r\n']/.test(str)) {
    return `"${escaped}"`;
  }
  return escaped;
}

export function serializeSafeCsv(headers: string[], rows: Array<Array<unknown>>): string {
  const headerLine = headers.map((h) => sanitizeCsvCell(h)).join(",");
  const bodyLines = rows.map((row) => row.map((cell) => sanitizeCsvCell(cell)).join(","));
  return [headerLine, ...bodyLines].join("\r\n") + "\r\n";
}
