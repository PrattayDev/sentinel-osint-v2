import fs from "node:fs";
import path from "node:path";
import { PGlite } from "@electric-sql/pglite";
import { NextRequest } from "next/server";
import sharp from "sharp";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { resetTestDatabase, withServiceRoleDb, withUserRls } from "@/lib/db";
import { deleteUserAccountHard, registerUserAccount } from "@/lib/auth/session";
import { executeUniversalInvestigation, getInvestigationDetails } from "@/lib/engine/orchestrator";
import { inspectAuthorizedUpload } from "@/lib/media/forensics";
import { buildAndPersistReport } from "@/lib/reports/generator";
import { GET as getGraph } from "@/app/api/graph/route";
import type { OsintProvider, ProviderResult } from "@/lib/providers/types";

const mocks = vi.hoisted(() => ({ sessionToken: undefined as string | undefined }));
vi.mock("next/headers", () => ({
  cookies: async () => ({
    get: () => (mocks.sessionToken ? { value: mocks.sessionToken } : undefined),
  }),
}));

const register = (email = "graph@example.com") =>
  registerUserAccount({
    email,
    fullName: "Graph Analyst",
    password: "StrongPassword99!",
    acceptEthicalUse: true,
  });
type User = Awaited<ReturnType<typeof register>>["user"];

/** Reports domain -> 1.1.1.1 plus one extra IP that only this run sees. */
function dnsProvider(extraIp: string): OsintProvider<string> {
  return {
    id: "fake-dns",
    name: "Fake DNS",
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
      const now = new Date().toISOString();
      return {
        providerId: "fake-dns",
        providerName: "Fake DNS",
        status: "completed",
        findings: [],
        entities: [],
        relationships: ["1.1.1.1", extraIp].map((ip) => ({
          sourceType: "domain",
          sourceValue: "example.com",
          targetType: "ip",
          targetValue: ip,
          relationshipType: "resolves_to_ip",
          confidence: "confirmed",
          sourceKey: "dns",
          observedAt: now,
        })),
        sources: [
          {
            key: "dns",
            providerId: "fake-dns",
            sourceName: "Fake DNS",
            sourceType: "dns_record",
            queriedAt: now,
            observedAt: now,
            citationLabel: `Citation from run with ${extraIp}`,
          },
        ],
        observedAt: now,
        queriedAt: now,
        durationMs: 1,
        errors: [],
        confidence: "confirmed",
        sensitivity: "public",
      } as ProviderResult;
    },
  };
}

async function run(user: User, extraIp: string): Promise<string> {
  const result = await executeUniversalInvestigation({
    userId: user.id,
    workspaceId: user.defaultWorkspaceId,
    input: {
      targetType: "domain",
      targetValue: "example.com",
      scopePurpose: "Graph regression test",
      authorizationConfirmed: true,
    },
    providerOverrides: [dnsProvider(extraIp)],
  });
  return String(result!.investigation.id);
}

async function graphOf(user: User, investigationId: string) {
  const details = await getInvestigationDetails(user.id, investigationId);
  const rels = details!.relationships as Array<Record<string, unknown>>;
  const ownSources = new Set((details!.sources as Array<{ id: string }>).map((s) => s.id));
  return {
    entities: (details!.entities as Array<{ canonical_value: string }>)
      .map((e) => e.canonical_value)
      .sort(),
    targets: rels.map((r) => r.target_value).sort(),
    citesOwnEvidence: rels.every((r) => ownSources.has(String(r.evidence_source_id))),
  };
}

const deleteInvestigation = (user: User, id: string) =>
  withUserRls(user.id, (tx) => tx.query("DELETE FROM public.investigations WHERE id = $1", [id]));

const graphFor = (ip: string) => ({
  entities: ["1.1.1.1", ip, "example.com"].sort(),
  targets: ["1.1.1.1", ip].sort(),
  citesOwnEvidence: true,
});

describe("Graph data shared between investigations", () => {
  beforeEach(async () => {
    await resetTestDatabase();
    mocks.sessionToken = undefined;
  });

  it("gives each run of the same target its own complete graph", async () => {
    const { user, sessionToken } = await register();
    const first = await run(user, "2.2.2.2");
    const second = await run(user, "3.3.3.3");

    expect(await graphOf(user, first)).toEqual(graphFor("2.2.2.2"));
    expect(await graphOf(user, second)).toEqual(graphFor("3.3.3.3"));

    mocks.sessionToken = sessionToken;
    for (const [id, ip] of [[first, "2.2.2.2"], [second, "3.3.3.3"]]) {
      const res = await getGraph(new NextRequest(`http://localhost/api/graph?investigationId=${id}`));
      const graph = await res.json();
      expect(graph.entities).toHaveLength(3);
      expect(graph.relationships).toHaveLength(2);
      for (const rel of graph.relationships) {
        expect(rel.citation_label).toBe(`Citation from run with ${ip}`);
      }

      const report = await buildAndPersistReport({
        userId: user.id,
        userEmail: user.email,
        workspaceId: user.defaultWorkspaceId,
        investigationId: id,
      });
      expect(report.relationshipAnalysis.map((r) => r.targetValue).sort()).toEqual(
        ["1.1.1.1", ip].sort()
      );
    }
  });

  it.each(["older", "newer"])("deleting the %s run keeps the other intact and removes orphans", async (which) => {
    const { user, sessionToken } = await register();
    const older = await run(user, "2.2.2.2");
    const newer = await run(user, "3.3.3.3");
    const [removed, kept, keptIp] =
      which === "older" ? [older, newer, "3.3.3.3"] : [newer, older, "2.2.2.2"];

    await deleteInvestigation(user, removed);
    expect(await graphOf(user, kept)).toEqual(graphFor(keptIp));

    // The workspace-wide graph drops data only the deleted run saw, and keeps citations
    mocks.sessionToken = sessionToken;
    const graph = await (await getGraph(new NextRequest("http://localhost/api/graph"))).json();
    expect(graph.entities).toHaveLength(3);
    expect(graph.relationships).toHaveLength(2);
    for (const rel of graph.relationships) {
      expect(rel.citation_label).toBe(`Citation from run with ${keptIp}`);
    }

    await deleteInvestigation(user, kept);
    const left = await withServiceRoleDb((tx) =>
      tx.query<{ n: number }>(
        "SELECT ((SELECT COUNT(*) FROM public.entities) + (SELECT COUNT(*) FROM public.entity_relationships))::int AS n"
      )
    );
    expect(left.rows[0].n).toBe(0);
  });

  it("keeps the file entity when the same file is uploaded twice and one upload is deleted", async () => {
    const { user } = await register();
    const buffer = await sharp({ create: { width: 8, height: 8, channels: 3, background: "red" } })
      .png()
      .toBuffer();
    const upload = () =>
      inspectAuthorizedUpload({
        userId: user.id,
        workspaceId: user.defaultWorkspaceId,
        fileName: "same.png",
        buffer,
        scopePurpose: "Graph regression test",
      });
    const first = await upload();
    const second = await upload();
    await deleteInvestigation(user, first.investigationId);
    const details = await getInvestigationDetails(user.id, second.investigationId);
    expect(details!.entities).toHaveLength(1);
  });

  it("isolates links between tenants and still allows full account deletion", async () => {
    const { user: a } = await register();
    const { user: b } = await register("other@example.com");
    const invA = await run(a, "2.2.2.2");
    const invB = await run(b, "2.2.2.2");

    const visible = await withUserRls(b.id, (tx) =>
      tx.query<{ investigation_id: string }>(
        "SELECT investigation_id FROM public.investigation_entities UNION ALL SELECT investigation_id FROM public.investigation_relationships"
      )
    );
    expect(new Set(visible.rows.map((r) => r.investigation_id))).toEqual(new Set([invB]));
    await expect(
      withUserRls(b.id, (tx) =>
        tx.query(
          "INSERT INTO public.investigation_entities (investigation_id, entity_id, workspace_id) SELECT $1, id, $2 FROM public.entities LIMIT 1",
          [invA, a.defaultWorkspaceId]
        )
      )
    ).rejects.toThrow(/row-level security/);

    await deleteUserAccountHard(a.id);
    expect(await graphOf(b, invB)).toEqual(graphFor("2.2.2.2"));
    const left = await withServiceRoleDb((tx) =>
      tx.query("SELECT 1 FROM public.entities WHERE workspace_id = $1", [a.defaultWorkspaceId])
    );
    expect(left.rows).toHaveLength(0);
  });

  // Managed hosts connect as a table owner without superuser or BYPASSRLS
  it.each(["superuser", "managed host owner"])("migrates existing data as %s, restoring links an older run lost", async (role) => {
    const db = new PGlite();
    if (role !== "superuser") {
      await db.exec(`
        CREATE ROLE app_owner CREATEROLE;
        GRANT CREATE ON DATABASE template1 TO app_owner; -- the database PGlite connects to
        ALTER SCHEMA public OWNER TO app_owner;
        SET ROLE app_owner;
      `);
    }
    const dir = path.join(process.cwd(), "supabase", "migrations");
    const files = fs.readdirSync(dir).sort();
    for (const f of files.filter((f) => f < "0004")) {
      await db.exec(fs.readFileSync(path.join(dir, f), "utf8"));
    }
    const id = (n: number) => `00000000-0000-4000-8000-00000000000${n}`;
    // Pre-fix state after two runs: entities moved to run 2, the relationship stayed with run 1
    await db.exec(`
      INSERT INTO profiles (id, email, full_name) VALUES ('${id(1)}', 'old@example.com', 'Old');
      INSERT INTO workspaces (id, name, slug, owner_id) VALUES ('${id(2)}', 'w', 'w', '${id(1)}');
      INSERT INTO investigations (id, workspace_id, created_by, title, target_type, target_value, normalized_target, scope_purpose)
        SELECT v::uuid, '${id(2)}', '${id(1)}', 't', 'domain', 'example.com', 'example.com', 'scope'
        FROM unnest(ARRAY['${id(3)}', '${id(4)}']) v;
      INSERT INTO entities (id, workspace_id, investigation_id, entity_type, canonical_value, label) VALUES
        ('${id(5)}', '${id(2)}', '${id(4)}', 'domain', 'example.com', 'example.com'),
        ('${id(6)}', '${id(2)}', '${id(4)}', 'ip', '1.1.1.1', '1.1.1.1');
      INSERT INTO entity_relationships (workspace_id, investigation_id, source_entity_id, target_entity_id, relationship_type, source_provider)
        VALUES ('${id(2)}', '${id(3)}', '${id(5)}', '${id(6)}', 'resolves_to_ip', 'dns');
    `);
    for (const f of files.filter((f) => f >= "0004")) {
      await db.exec(fs.readFileSync(path.join(dir, f), "utf8"));
    }

    const links = await db.query<{ investigation_id: string; n: number }>(
      "SELECT investigation_id, COUNT(*)::int AS n FROM investigation_entities GROUP BY 1 ORDER BY 1"
    );
    expect(links.rows).toEqual([
      { investigation_id: id(3), n: 2 },
      { investigation_id: id(4), n: 2 },
    ]);
    // Deleting run 2 used to destroy run 1's graph
    await db.exec(`INSERT INTO workspace_members (workspace_id, user_id, role) VALUES ('${id(2)}', '${id(1)}', 'owner')`);
    const deleteAsUser = (invId: string) =>
      db.transaction(async (tx) => {
        await tx.query("SELECT set_config('request.jwt.claim.sub', $1, true)", [id(1)]);
        await tx.exec("SET LOCAL ROLE authenticated");
        const res = await tx.query("DELETE FROM investigations WHERE id = $1 RETURNING id", [invId]);
        expect(res.rows).toHaveLength(1);
      });
    await deleteAsUser(id(4));
    const left = await db.query<{ e: number; r: number }>(
      "SELECT (SELECT COUNT(*) FROM entities)::int AS e, (SELECT COUNT(*) FROM investigation_relationships)::int AS r"
    );
    expect(left.rows[0]).toEqual({ e: 2, r: 1 });
    await deleteAsUser(id(3));
    const orphans = await db.query("SELECT id FROM entities UNION ALL SELECT id FROM entity_relationships");
    expect(orphans.rows).toHaveLength(0);
    await db.close();
  });
});
