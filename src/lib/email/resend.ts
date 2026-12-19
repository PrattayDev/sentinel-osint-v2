import { getEnv } from "@/lib/config/env";
import { logger } from "@/lib/logger";

const RESEND_API_URL = "https://api.resend.com/emails";
const DEFAULT_EMAIL_FROM = "Sentinel OSINT <onboarding@resend.dev>";

export class EmailDeliveryError extends Error {
  public readonly statusCode: number;
  constructor(message: string, statusCode = 502) {
    super(message);
    this.name = "EmailDeliveryError";
    this.statusCode = statusCode;
  }
}

function escapeHtml(input: string): string {
  return input
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export async function sendPasswordResetEmail(params: {
  to: string;
  resetToken: string;
  expiresMinutes?: number;
}): Promise<{ id: string }> {
  const env = getEnv();
  const apiKey = env.RESEND_API_KEY?.trim();
  if (!apiKey) {
    throw new EmailDeliveryError("RESEND_API_KEY is not configured.", 503);
  }

  const from = env.EMAIL_FROM?.trim() || DEFAULT_EMAIL_FROM;
  const expiresMinutes = params.expiresMinutes ?? 30;
  const appUrl = env.NEXT_PUBLIC_APP_URL.replace(/\/+$/, "");
  const resetUrl = `${appUrl}/login?tab=reset&token=${encodeURIComponent(params.resetToken)}`;

  const safeToken = escapeHtml(params.resetToken);
  const safeUrl = escapeHtml(resetUrl);

  const html = `
<!DOCTYPE html>
<html lang="en">
  <body style="margin:0;padding:24px;background-color:#fffbeb;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;color:#1c1917;">
    <div style="max-width:560px;margin:0 auto;background:#ffffff;border:1px solid #fcd34d;border-radius:16px;overflow:hidden;box-shadow:0 4px 16px rgba(180,83,9,0.08);">
      <div style="background:linear-gradient(135deg,#fef3c7,#fde68a);padding:20px 28px;border-bottom:1px solid #fcd34d;">
        <div style="font-size:12px;font-weight:700;letter-spacing:0.08em;color:#78350f;text-transform:uppercase;">
          Sentinel OSINT // Workspace Security
        </div>
        <h1 style="margin:8px 0 0;font-size:22px;font-weight:800;color:#1c1917;">
          Password Reset Request
        </h1>
      </div>
      <div style="padding:28px;">
        <p style="margin:0 0 16px;font-size:14px;line-height:1.6;color:#44403c;">
          We received a request to reset the password for your Sentinel OSINT workspace account.
          Use the button below or paste the one-time reset token into the Password Reset form.
        </p>
        <div style="margin:20px 0;text-align:center;">
          <a href="${safeUrl}" style="display:inline-block;background:#f59e0b;color:#1c1917;font-weight:700;font-size:14px;text-decoration:none;padding:12px 24px;border-radius:10px;border:1px solid #d97706;">
            Open Password Reset Form
          </a>
        </div>
        <div style="margin:20px 0;padding:14px 16px;background:#fefce8;border:1px dashed #d97706;border-radius:10px;">
          <div style="font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:0.06em;color:#92400e;margin-bottom:6px;">
            One-Time Reset Token (valid for ${expiresMinutes} minutes)
          </div>
          <code style="display:block;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:13px;word-break:break-all;color:#1c1917;">${safeToken}</code>
        </div>
        <p style="margin:16px 0 0;font-size:12px;line-height:1.6;color:#78716c;">
          Completing a password reset immediately invalidates all active sessions for your account.
          If you did not request this reset, you can safely ignore this email.
        </p>
      </div>
    </div>
  </body>
</html>`.trim();

  const text = [
    "Sentinel OSINT — Password Reset Request",
    "",
    `Use this one-time reset token (valid for ${expiresMinutes} minutes):`,
    params.resetToken,
    "",
    "Or open the reset form directly:",
    resetUrl,
    "",
    "If you did not request this reset, you can safely ignore this email.",
  ].join("\n");

  let response: Response;
  try {
    response = await fetch(RESEND_API_URL, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${apiKey}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        from,
        to: [params.to],
        subject: "Sentinel OSINT — Your Password Reset Token",
        html,
        text,
      }),
      signal: AbortSignal.timeout(10_000),
    });
  } catch (err) {
    logger.error("Resend API network request failed", {
      error: err instanceof Error ? err.message : String(err),
    });
    throw new EmailDeliveryError("Could not reach Resend email service. Please try again shortly.");
  }

  let payload: { id?: string; message?: string; name?: string } = {};
  try {
    payload = (await response.json()) as { id?: string; message?: string; name?: string };
  } catch {
    // Non-JSON upstream error body
  }

  if (!response.ok) {
    logger.error("Resend API rejected password reset email", {
      status: response.status,
      errorName: payload.name,
      errorMessage: payload.message,
    });
    throw new EmailDeliveryError(
      payload.message
        ? `Email delivery failed via Resend: ${payload.message}`
        : `Email delivery failed via Resend (HTTP ${response.status}).`,
      502
    );
  }

  logger.info("Password reset email dispatched via Resend", {
    emailId: payload.id ?? "unknown",
  });

  return { id: payload.id ?? "sent" };
}
