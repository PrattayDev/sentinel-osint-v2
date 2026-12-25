import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { NextRequest } from "next/server";
import sharp from "sharp";
import { resetTestDatabase, withServiceRoleDb } from "@/lib/db";
import { registerUserAccount } from "@/lib/auth/session";
import { executeUniversalInvestigation, getInvestigationDetails } from "@/lib/engine/orchestrator";
import { inspectAuthorizedUpload, revealRedactedFindingGeolocation } from "@/lib/media/forensics";
import { RATE_LIMIT_PROFILES, resetRateLimitBucketsForTesting } from "@/lib/security/rate-limiter";
import { POST as requestReset } from "@/app/api/auth/reset-password/route";
import { POST as investigationAction } from "@/app/api/investigations/[id]/route";
import type { OsintProvider, ProviderResult } from "@/lib/providers/types";

const mocks = vi.hoisted(() => ({
  afterTasks: [] as Array<() => unknown>,
  sessionToken: undefined as string | undefined,
}));

vi.mock("next/server", async (importOriginal) => ({
  ...(await importOriginal<typeof import("next/server")>()),
  after: (task: () => unknown) => {
    mocks.afterTasks.push(task);
  },
}));

vi.mock("next/headers", () => ({
  cookies: async () => ({
    get: () => (mocks.sessionToken ? { value: mocks.sessionToken } : undefined),
  }),
}));

const register = () =>
  registerUserAccount({
    email: "analyst@example.com",
    fullName: "Quick Fix Analyst",
    password: "StrongPassword99!",
    acceptEthicalUse: true,
  });

const investigationInput = {
  targetType: "domain",
  targetValue: "example.com",
  scopePurpose: "Regression test",
  authorizationConfirmed: true,
};

function fakeProvider(id: string, onExecute: () => Promise<void>): OsintProvider<string> {
  return {
    id,
    name: id,
    category: "Test",
    supportedTypes: ["domain"],
    requiresApiKey: false,
    apiKeyEnvVars: [],
    freeTierAvailable: true,
    commercialNote: "",
    dataSentDisclosure: "",
    isExternalSubmission: false,
    isConfigured: () => true,
    validateInput: (input: unknown) => String(input),
    async execute(): Promise<ProviderResult> {
      await onExecute();
      const now = new Date().toISOString();
      return {
        providerId: id,
        providerName: id,
        status: "completed",
        findings: [],
        entities: [],
        relationships: [],
        sources: [],
        observedAt: now,
        queriedAt: now,
        durationMs: 1,
        errors: [],
        confidence: "confirmed",
        sensitivity: "public",
      };
    },
  };
}

describe("Quick security and correctness fixes", () => {
  beforeEach(async () => {
    await resetTestDatabase();
    resetRateLimitBucketsForTesting();
    mocks.afterTasks.length = 0;
    mocks.sessionToken = undefined;
  });

  afterEach(() => {
    vi.unstubAllEnvs();
    vi.restoreAllMocks();
  });

  it("never returns redacted GPS data in investigation details, while the audited reveal still works", async () => {
    const { user } = await register();
    const buffer = await sharp({
      create: { width: 32, height: 32, channels: 3, background: "red" },
    })
      .withExif({
        IFD3: {
          GPSLatitudeRef: "N",
          GPSLatitude: "51/1 30/1 0/1",
          GPSLongitudeRef: "W",
          GPSLongitude: "0/1 7/1 0/1",
        },
      })
      .jpeg()
      .toBuffer();
    const upload = await inspectAuthorizedUpload({
      userId: user.id,
      workspaceId: user.defaultWorkspaceId,
      fileName: "gps.jpg",
      buffer,
      scopePurpose: "Regression test",
    });

    const details = await getInvestigationDetails(user.id, upload.investigationId);
    const findings = details!.findings as Array<Record<string, unknown>>;
    const gps = findings.find((f) => f.feature_code === "IMG-09");
    expect(gps?.has_redacted_data).toBe(true);
    expect(findings.every((f) => !("redacted_data" in f))).toBe(true);
    // Match field names, not values: "51.5" also occurs in timestamps
    expect(JSON.stringify(details)).not.toMatch(/"(latitude|longitude)":/);

    const revealed = await revealRedactedFindingGeolocation({
      userId: user.id,
      workspaceId: user.defaultWorkspaceId,
      findingId: String(gps!.id),
      justification: "Regression test reveal",
    });
    expect(revealed.latitude).toBeCloseTo(51.5);
  });

  it.each([200, 403])(
    "gives identical reset responses for known and unknown emails (email API status %i)",
    async (emailStatus) => {
      await register();
      vi.stubEnv("RESEND_API_KEY", "re_test_key");
      const fetchSpy = vi
        .spyOn(globalThis, "fetch")
        .mockImplementation(async () => Response.json({ id: "email_1" }, { status: emailStatus }));

      const responses = [];
      for (const email of ["analyst@example.com", "nobody@example.com"]) {
        const res = await requestReset(
          new NextRequest("http://localhost/api/auth/reset-password", {
            method: "POST",
            body: JSON.stringify({ email }),
          })
        );
        responses.push({ status: res.status, body: await res.json() });
      }

      expect(responses[0]).toEqual(responses[1]);
      expect(Object.keys(responses[0].body)).toEqual(["message"]);
      // Nothing account-dependent may happen before the response is sent
      expect(fetchSpy).not.toHaveBeenCalled();

      for (const task of mocks.afterTasks) await task();
      expect(fetchSpy).toHaveBeenCalledTimes(1);
    }
  );

  it("keeps a cancellation made by another instance and skips the remaining providers", async () => {
    const { user } = await register();
    let laterProviderRuns = 0;
    const cancelling = fakeProvider("cancelling", async () => {
      // Direct DB write: another instance has no access to this one's AbortController
      await withServiceRoleDb(async (tx) => {
        await tx.query("UPDATE public.investigations SET status = 'cancelled', completed_at = NOW()");
        await tx.query(
          "UPDATE public.investigation_jobs SET status = 'cancelled', cancel_requested = true"
        );
      });
    });
    const waiting = ["w1", "w2", "w3"].map((id) =>
      fakeProvider(id, () => new Promise((resolve) => setTimeout(resolve, 300)))
    );
    const later = fakeProvider("later", async () => {
      laterProviderRuns++;
    });

    const result = await executeUniversalInvestigation({
      userId: user.id,
      workspaceId: user.defaultWorkspaceId,
      input: investigationInput,
      providerOverrides: [cancelling, ...waiting, later],
    });

    expect(result!.investigation.status).toBe("cancelled");
    expect(laterProviderRuns).toBe(0);
    const rows = await withServiceRoleDb(async (tx) => ({
      jobs: (await tx.query<{ status: string }>("SELECT status FROM public.investigation_jobs")).rows,
      audits: (
        await tx.query<{ status: string }>(
          "SELECT metadata->>'status' AS status FROM public.audit_events WHERE action = 'investigation.executed'"
        )
      ).rows,
    }));
    expect(rows.jobs).toEqual([{ status: "cancelled" }]);
    expect(rows.audits).toEqual([{ status: "cancelled" }]);
  });

  it("applies the investigation creation limit to re-runs but not to cancels", async () => {
    const { sessionToken } = await register();
    mocks.sessionToken = sessionToken;
    const id = "00000000-0000-4000-8000-000000000000";
    const act = (action: string) =>
      investigationAction(
        new NextRequest(`http://localhost/api/investigations/${id}`, {
          method: "POST",
          body: JSON.stringify({ action }),
        }),
        { params: Promise.resolve({ id }) }
      );

    for (let i = 0; i < RATE_LIMIT_PROFILES.createInvestigation.limit; i++) {
      expect((await act("rerun")).status).toBe(404);
    }
    expect((await act("rerun")).status).toBe(429);
    expect((await act("cancel")).status).toBe(404);
  });
});
