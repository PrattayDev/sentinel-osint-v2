import { NextRequest, NextResponse } from "next/server";
import { requireServerSession } from "@/lib/auth/session";
import {
  FileSecurityError,
  inspectAuthorizedUpload,
  MAX_UPLOAD_BYTES,
} from "@/lib/media/forensics";
import { enforceApiRateLimit, getClientIp, handleApiError } from "@/lib/api-helpers";
import { RATE_LIMIT_PROFILES } from "@/lib/security/rate-limiter";

export async function POST(req: NextRequest) {
  try {
    const user = await requireServerSession();
    const limited = await enforceApiRateLimit(`media:upload:${user.id}`, RATE_LIMIT_PROFILES.mediaUpload);
    if (limited) return limited;

    const contentLength = Number(req.headers.get("content-length") ?? "0");
    if (contentLength > MAX_UPLOAD_BYTES + 65_536) {
      throw new FileSecurityError(
        `Request payload exceeds maximum 10 MiB upload limit.`,
        "FILE_TOO_LARGE"
      );
    }

    const formData = await req.formData();
    const fileEntry = formData.get("file");
    const scopePurpose = String(formData.get("scopePurpose") ?? "Authorized media forensic inspection").trim();
    const enableOcr = String(formData.get("enableOcr") ?? "false") === "true";

    if (!fileEntry || !(fileEntry instanceof File)) {
      throw new FileSecurityError("No valid 'file' field provided in multipart form.", "MISSING_FILE");
    }

    if (fileEntry.size > MAX_UPLOAD_BYTES) {
      throw new FileSecurityError(
        `Uploaded file (${fileEntry.size} bytes) exceeds 10 MiB limit.`,
        "FILE_TOO_LARGE"
      );
    }

    const arrayBuffer = await fileEntry.arrayBuffer();
    const buffer = Buffer.from(arrayBuffer);

    const inspected = await inspectAuthorizedUpload({
      userId: user.id,
      workspaceId: user.defaultWorkspaceId,
      fileName: fileEntry.name,
      buffer,
      scopePurpose: scopePurpose || "Authorized media forensic inspection",
      enableOcr,
      ipAddress: getClientIp(req),
    });

    return NextResponse.json(inspected, { status: 201 });
  } catch (err) {
    return handleApiError(err);
  }
}
