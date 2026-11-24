"use client";

import React, { useState } from "react";
import Link from "next/link";
import { UploadCloud, ShieldCheck, AlertTriangle, ExternalLink } from "lucide-react";
import { FindingsTable, type FindingRow } from "@/components/osint/FindingsTable";

export default function MediaDocumentIntelligencePage() {
  const [file, setFile] = useState<File | null>(null);
  const [scopePurpose, setScopePurpose] = useState(
    "Authorized digital forensics & metadata provenance verification"
  );
  const [enableOcr, setEnableOcr] = useState(false);
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [result, setResult] = useState<{
    investigationId: string;
    fileKind: string;
    hashes: { md5: string; sha1: string; sha256: string };
    dHash: string | null;
    findings: FindingRow[];
  } | null>(null);

  async function handleInspect(e: React.FormEvent) {
    e.preventDefault();
    if (!file) {
      setErrorMsg("Select a valid image, PDF, or Office document (<= 10 MiB).");
      return;
    }
    setLoading(true);
    setErrorMsg(null);
    try {
      const fd = new FormData();
      fd.append("file", file);
      fd.append("scopePurpose", scopePurpose);
      fd.append("enableOcr", String(enableOcr));

      const res = await fetch("/api/media/inspect", {
        method: "POST",
        body: fd,
      });
      const data = await res.json();
      if (!res.ok) {
        setErrorMsg(data.error || "File inspection failed");
        return;
      }
      setResult(data);
    } catch (err) {
      setErrorMsg((err as Error).message);
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-extrabold tracking-tight text-foreground">
          Image & Document Intelligence (Sandboxed Local Forensics)
        </h1>
        <p className="mt-1.5 text-sm leading-relaxed text-muted-foreground max-w-4xl">
          Magic-byte signature verification, MD5/SHA-1/SHA-256 digests, 64-bit perceptual dHash,
          EXIF/XMP/IPTC metadata (GPS coordinates redacted by default), safe PDF & OOXML metadata
          inspection without macro/script execution, optional local OCR, and workspace duplicate
          detection.
        </p>
      </div>

      <div className="rounded-xl border border-amber-300 bg-amber-50/90 dark:border-amber-500/30 dark:bg-amber-500/10 p-4 text-sm text-foreground/90 leading-relaxed shadow-sm">
        <strong className="text-amber-900 dark:text-amber-300">
          Strict Privacy & Safety Boundary:
        </strong>{" "}
        Uploaded files are processed 100% locally in memory (max 10 MiB), never auto-uploaded to
        external reverse image services, and facial recognition / biometric identification of
        individuals is strictly prohibited.
      </div>

      <form
        onSubmit={handleInspect}
        className="rounded-2xl border border-border bg-card p-6 space-y-5 shadow-sm"
      >
        <div>
          <label
            htmlFor="media-file-input"
            className="flex flex-col items-center justify-center rounded-xl border-2 border-dashed border-amber-400/70 bg-amber-50/50 dark:border-amber-500/40 dark:bg-secondary/30 p-8 cursor-pointer hover:bg-amber-100/50 dark:hover:bg-amber-500/10 transition-colors"
          >
            <UploadCloud className="h-9 w-9 text-amber-700 dark:text-amber-300 mb-2.5" />
            <span className="text-sm font-semibold text-foreground text-center">
              {file
                ? `${file.name} (${(file.size / 1024).toFixed(1)} KB)`
                : "Click to select JPEG, PNG, WebP, GIF, TIFF, PDF, DOCX, XLSX, or PPTX (Max 10 MiB)"}
            </span>
            <input
              id="media-file-input"
              type="file"
              accept=".jpg,.jpeg,.png,.webp,.gif,.tif,.tiff,.pdf,.docx,.xlsx,.pptx"
              onChange={(e) => setFile(e.target.files?.[0] ?? null)}
              className="sr-only"
            />
          </label>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-12 gap-4 items-end">
          <div className="md:col-span-7">
            <label htmlFor="media-scope" className="block text-sm font-semibold text-foreground mb-1.5">
              Authorized Scope & Evidence Note
            </label>
            <input
              id="media-scope"
              type="text"
              required
              minLength={5}
              value={scopePurpose}
              onChange={(e) => setScopePurpose(e.target.value)}
              className="w-full rounded-lg border border-input bg-background px-3.5 py-2.5 text-sm focus:border-amber-500 focus:outline-none"
            />
          </div>
          <label className="md:col-span-2 flex items-center gap-2.5 text-sm font-medium py-2.5 cursor-pointer">
            <input
              type="checkbox"
              checked={enableOcr}
              onChange={(e) => setEnableOcr(e.target.checked)}
              className="h-4 w-4 rounded border-input accent-amber-500"
            />
            <span>Run Local OCR</span>
          </label>
          <button
            type="submit"
            disabled={loading}
            className="md:col-span-3 inline-flex items-center justify-center gap-2 rounded-lg bg-gradient-to-r from-amber-400 via-amber-500 to-yellow-500 border border-amber-600/30 px-5 py-2.5 text-sm font-bold text-stone-950 shadow-sm hover:from-amber-500 hover:to-amber-400 disabled:opacity-50"
          >
            <ShieldCheck className="h-4 w-4" />
            <span>{loading ? "Inspecting..." : "Analyze File"}</span>
          </button>
        </div>
      </form>

      {errorMsg && (
        <div
          role="alert"
          className="flex items-start gap-2.5 rounded-xl border border-red-300 bg-red-50 p-4 text-sm text-red-900 dark:border-red-500/40 dark:bg-red-500/10 dark:text-red-200"
        >
          <AlertTriangle className="h-5 w-5 shrink-0 mt-0.5 text-red-600 dark:text-red-400" />
          <span>{errorMsg}</span>
        </div>
      )}

      {result && (
        <div className="space-y-5">
          <div className="rounded-2xl border border-border bg-card p-5 flex flex-wrap items-center justify-between gap-3 text-sm shadow-sm">
            <div className="space-y-1 font-mono text-xs">
              <div>
                <span className="text-muted-foreground">Format:</span>{" "}
                <span className="text-amber-800 dark:text-amber-300 uppercase font-bold">
                  {result.fileKind}
                </span>
                {result.dHash && (
                  <>
                    {" "}
                    • <span className="text-muted-foreground">dHash:</span>{" "}
                    <span className="text-foreground font-semibold">{result.dHash}</span>
                  </>
                )}
              </div>
              <div className="break-all">
                <span className="text-muted-foreground">SHA-256:</span> {result.hashes.sha256}
              </div>
            </div>
            <div className="flex items-center gap-2.5">
              <Link
                href={`/search?q=${result.hashes.sha256}`}
                className="inline-flex items-center gap-1.5 rounded-lg border border-amber-400 bg-amber-100 px-3.5 py-2 text-xs font-bold text-amber-950 hover:bg-amber-200 dark:border-amber-500/40 dark:bg-amber-500/20 dark:text-amber-200"
              >
                <span>Pivot Hash to Threat Intel</span>
                <ExternalLink className="h-3.5 w-3.5" />
              </Link>
              <Link
                href={`/investigations/${result.investigationId}`}
                className="rounded-lg border border-border bg-secondary px-3.5 py-2 text-xs font-semibold hover:border-amber-400"
              >
                Open Saved Record
              </Link>
            </div>
          </div>

          <FindingsTable findings={result.findings} />
        </div>
      )}
    </div>
  );
}
