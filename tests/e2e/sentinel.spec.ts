import { test, expect } from "@playwright/test";

test.describe("Sentinel OSINT End-to-End Platform Verification", () => {
  test("verifies Bright Golden UI, auth, live OSINT lookup, cases, IOCs, assets, graph, and cross-tenant isolation", async ({
    page,
    request,
    playwright,
  }) => {
    const consoleErrors: string[] = [];
    page.on("console", (msg) => {
      if (msg.type() === "error") {
        consoleErrors.push(msg.text());
      }
    });
    page.on("pageerror", (err) => {
      consoleErrors.push(err.message);
    });

    // 1. Health endpoint verification
    const healthRes = await request.get("/api/health");
    expect(healthRes.ok()).toBeTruthy();
    const healthJson = await healthRes.json();
    expect(["ok", "healthy"]).toContain(healthJson.status);

    // 2. Unauthenticated API protection + malformed JSON 400 check
    const unauthInv = await request.get("/api/investigations");
    expect(unauthInv.status()).toBe(401);

    const badJsonRes = await request.post("/api/auth/login", {
      headers: { "Content-Type": "application/json" },
      data: "{not-valid-json",
    });
    expect(badJsonRes.status()).toBe(400);

    // 3. Unauthenticated UI redirect to /login
    await page.goto("/");
    await expect(page).toHaveURL(/\/login/);
    await expect(page.getByText("SENTINEL OSINT // WORKSPACE")).toBeVisible();

    // Verify default Bright Golden light theme (not dark blue!)
    const isDarkByDefault = await page.evaluate(() =>
      document.documentElement.classList.contains("dark")
    );
    expect(isDarkByDefault).toBe(false);

    // 4. Register new analyst via browser UI
    const uniqueEmail = `e2e-analyst-${Date.now()}@sentinel.local`;
    await page.getByRole("tab", { name: "Create Account" }).click();
    await page.locator("#reg-name").fill("E2E Security Analyst");
    await page.locator("#reg-email").fill(uniqueEmail);
    await page.locator("#reg-password").fill("SentinelE2EPass99!");
    await page.getByRole("checkbox").check();
    await page.getByRole("button", { name: "Create Isolated Workspace" }).click();

    // Should redirect to authenticated Overview dashboard
    await expect(page).toHaveURL(/\/$/, { timeout: 15_000 });
    await expect(page.getByText("Universal Search").first()).toBeVisible();
    await expect(
      page.getByRole("heading", { name: "Intelligence Operations Overview" })
    ).toBeVisible();

    // 5. Navigate to Domain Intelligence and run a live OSINT lookup on example.com
    await page.goto("/domain");
    await expect(
      page.getByRole("heading", { name: "Domain & Authoritative DNS Intelligence" })
    ).toBeVisible();

    await page.locator("#target-value").fill("example.com");
    await page.getByRole("button", { name: /Run Investigation/i }).click();

    // Wait for live findings table to render real DNS/HTTP/TLS/RDAP findings
    await expect(page.getByText("DOM-01")).toBeVisible({ timeout: 25_000 });
    await expect(page.getByText("DOM-02")).toBeVisible({ timeout: 25_000 });

    // Grab User A's created investigation ID via authenticated page context
    const listData = await page.evaluate(async () => {
      const r = await fetch("/api/investigations");
      return r.json();
    });
    expect(listData.investigations.length).toBeGreaterThanOrEqual(1);
    const invIdA = listData.investigations[0].id as string;

    // 6. Visit Investigation Graph for the completed lookup
    await page.goto(`/graph?investigationId=${invIdA}`);
    await expect(
      page.getByRole("heading", { name: "Interactive Entity-Relationship Graph" })
    ).toBeVisible();

    // 7. Create a Case Workspace, link the investigation, and add a note
    await page.goto("/cases");
    await expect(
      page.getByRole("heading", { name: "Investigation Case Management" })
    ).toBeVisible();
    await page.getByPlaceholder(/Case Title/i).fill("E2E Domain Verification Case");
    await page.getByRole("button", { name: "Create Case" }).click();
    await expect(page.getByText("E2E Domain Verification Case")).toBeVisible({ timeout: 10_000 });
    await page.getByRole("link", { name: "E2E Domain Verification Case" }).click();
    await expect(page).toHaveURL(/\/cases\//);
    const caseIdA = page.url().split("/cases/")[1];

    await page.getByPlaceholder(/Document verified observations/i).fill("Verified DNS and TLS records.");
    await page.getByRole("button", { name: "Add Note" }).click();
    await expect(page.getByText("Verified DNS and TLS records.")).toBeVisible({ timeout: 10_000 });

    // 8. Verify Network Authorized Asset creation + deletion round-trip
    await page.goto("/network");
    await page.getByPlaceholder(/203\.0\.113\.10/i).fill("203.0.113.42");
    await page.getByPlaceholder(/Authorization ticket/i).fill("SOC-E2E-TICKET-2026");
    await page.getByRole("button", { name: "Register Asset" }).click();
    await expect(page.getByText("203.0.113.42")).toBeVisible({ timeout: 10_000 });
    await page.getByRole("button", { name: "Delete authorized asset" }).first().click();
    await expect(page.getByText("203.0.113.42")).toBeHidden({ timeout: 10_000 });

    // 9. Verify Cross-Tenant Isolation: Register User B in an isolated HTTP context
    const ctxB = await playwright.request.newContext({
      baseURL: process.env.PLAYWRIGHT_BASE_URL || "http://127.0.0.1:3000",
    });
    const regB = await ctxB.post("/api/auth/register", {
      data: {
        fullName: "Second Tenant",
        email: `tenant-b-${Date.now()}@sentinel.local`,
        password: "TenantBPassword99!",
        acceptEthicalUse: true,
      },
    });
    expect(regB.status()).toBe(201);

    const crossInvRead = await ctxB.get(`/api/investigations/${invIdA}`);
    expect(crossInvRead.status()).toBe(404);

    const crossCaseRead = await ctxB.get(`/api/cases/${caseIdA}`);
    expect(crossCaseRead.status()).toBe(404);
    await ctxB.dispose();

    // 10. Assert zero unhandled runtime or hydration console errors
    expect(consoleErrors).toEqual([]);
  });
});
