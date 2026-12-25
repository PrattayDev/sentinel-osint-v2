import crypto from "node:crypto";

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export function generateTotpSecret(byteLength = 20): string {
  const buf = crypto.randomBytes(byteLength);
  let bits = 0;
  let value = 0;
  let output = "";
  for (const byte of buf) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return output;
}

function base32Decode(encoded: string): Buffer {
  const cleaned = encoded.toUpperCase().replace(/[^A-Z2-7]/g, "");
  let bits = 0;
  let value = 0;
  const bytes: number[] = [];
  for (const ch of cleaned) {
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx === -1) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(bytes);
}

export function computeTotpCode(secretBase32: string, timestampMs = Date.now(), stepSeconds = 30): string {
  const counter = Math.floor(timestampMs / 1000 / stepSeconds);
  const counterBuf = Buffer.alloc(8);
  counterBuf.writeBigUInt64BE(BigInt(counter));
  const key = base32Decode(secretBase32);
  const hmac = crypto.createHmac("sha1", key).update(counterBuf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const binary =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);
  const otp = binary % 1_000_000;
  return String(otp).padStart(6, "0");
}

/** Returns the time step the code belongs to (allowing one step of clock drift), or null. */
export function matchTotpStep(
  secretBase32: string,
  userCode: string,
  nowMs = Date.now()
): number | null {
  const normalized = userCode.trim().replace(/\s+/g, "");
  if (!/^\d{6}$/.test(normalized)) return null;
  for (const offset of [-1, 0, 1]) {
    const candidateMs = nowMs + offset * 30_000;
    const candidate = computeTotpCode(secretBase32, candidateMs);
    if (
      crypto.timingSafeEqual(
        Buffer.from(candidate, "utf8"),
        Buffer.from(normalized, "utf8")
      )
    ) {
      return Math.floor(candidateMs / 30_000);
    }
  }
  return null;
}

export function verifyTotpCode(secretBase32: string, userCode: string, nowMs = Date.now()): boolean {
  return matchTotpStep(secretBase32, userCode, nowMs) !== null;
}

export function buildTotpOtpAuthUri(email: string, secretBase32: string): string {
  const issuer = "Sentinel OSINT";
  const label = encodeURIComponent(`${issuer}:${email}`);
  return `otpauth://totp/${label}?secret=${secretBase32}&issuer=${encodeURIComponent(issuer)}&algorithm=SHA1&digits=6&period=30`;
}
