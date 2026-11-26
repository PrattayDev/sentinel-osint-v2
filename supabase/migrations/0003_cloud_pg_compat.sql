-- =============================================================================
-- SENTINEL OSINT — CLOUD MANAGED POSTGRESQL COMPATIBILITY MIGRATION (0003)
-- Ensures seamless operation on Neon, Supabase, Prisma Postgres, RDS, and PGlite
-- =============================================================================

-- 1. Grant anon & authenticated role membership to the connecting DB owner role
--    so PostgreSQL 16+ allows `SET LOCAL ROLE authenticated` / `SET LOCAL ROLE anon`
--    even on non-superuser managed database roles (e.g. Neon `neondb_owner`).
DO $$
BEGIN
  IF current_user NOT IN ('anon', 'authenticated') THEN
    EXECUTE format('GRANT anon, authenticated TO %I', current_user);
  END IF;
EXCEPTION
  WHEN insufficient_privilege OR duplicate_object OR undefined_object THEN
    NULL;
END
$$;

-- 2. On managed PostgreSQL hosts where the table owner lacks SUPERUSER/BYPASSRLS,
--    `FORCE ROW LEVEL SECURITY` also evaluates RLS policies for the owner role
--    inside `withServiceRoleDb()` and `SECURITY DEFINER` helpers.
--    Grant explicit service-owner policies ONLY to `current_user` (never `anon`,
--    `authenticated`, or `PUBLIC`), preserving strict zero-trust RLS isolation
--    whenever `SET LOCAL ROLE authenticated` or `SET LOCAL ROLE anon` is active.
DO $$
DECLARE
  tbl text;
  owner_role text := current_user;
  managed_tables text[] := ARRAY[
    'local_auth_credentials',
    'local_auth_sessions',
    'profiles',
    'workspaces',
    'workspace_members',
    'investigations',
    'investigation_targets',
    'investigation_jobs',
    'provider_executions',
    'evidence_sources',
    'findings',
    'entities',
    'entity_relationships',
    'cases',
    'case_investigations',
    'case_notes',
    'reports',
    'report_exports',
    'provider_configuration',
    'ioc_entries',
    'authorized_assets',
    'usage_events',
    'audit_events',
    'retention_policies'
  ];
BEGIN
  IF owner_role IN ('anon', 'authenticated') THEN
    RETURN;
  END IF;

  FOREACH tbl IN ARRAY managed_tables LOOP
    IF NOT EXISTS (
      SELECT 1
      FROM pg_policies
      WHERE schemaname = 'public'
        AND tablename = tbl
        AND policyname = 'service_owner_full_access'
    ) THEN
      EXECUTE format(
        'CREATE POLICY service_owner_full_access ON public.%I FOR ALL TO %I USING (true) WITH CHECK (true)',
        tbl,
        owner_role
      );
    END IF;
  END LOOP;
END
$$;
