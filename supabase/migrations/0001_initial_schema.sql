-- =============================================================================
-- SENTINEL OSINT — INITIAL POSTGRESQL SCHEMA MIGRATION (0001)
-- Compatible with Supabase PostgreSQL 15/16+ and Embedded PostgreSQL 16 (PGlite)
-- =============================================================================

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
    CREATE ROLE anon NOLOGIN;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
    CREATE ROLE authenticated NOLOGIN;
  END IF;
END
$$;

CREATE SCHEMA IF NOT EXISTS auth;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_proc p
    JOIN pg_namespace n ON p.pronamespace = n.oid
    WHERE n.nspname = 'auth' AND p.proname = 'uid'
  ) THEN
    EXECUTE $fn$
      CREATE FUNCTION auth.uid() RETURNS uuid
      LANGUAGE sql STABLE
      AS $body$
        SELECT COALESCE(
          NULLIF(current_setting('request.jwt.claim.sub', true), ''),
          (NULLIF(current_setting('request.jwt.claims', true), '')::jsonb ->> 'sub')
        )::uuid;
      $body$;
    $fn$;
  END IF;
END
$$;

DO $$
BEGIN
  GRANT USAGE ON SCHEMA auth TO anon, authenticated;
  GRANT EXECUTE ON FUNCTION auth.uid() TO anon, authenticated;
EXCEPTION
  WHEN insufficient_privilege THEN
    NULL;
END
$$;

-- Updated-at trigger helper
CREATE OR REPLACE FUNCTION public.set_updated_at()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  NEW.updated_at = NOW();
  RETURN NEW;
END;
$$;

-- -----------------------------------------------------------------------------
-- 1. PROFILES & LOCAL AUTHENTICATION BACKING (Server-Only Auth Tables)
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.profiles (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  email text NOT NULL UNIQUE,
  full_name text NOT NULL DEFAULT '',
  system_role text NOT NULL DEFAULT 'analyst' CHECK (system_role IN ('analyst', 'admin')),
  mfa_enabled boolean NOT NULL DEFAULT false,
  ethical_use_accepted_at timestamptz NOT NULL DEFAULT NOW(),
  email_verified_at timestamptz,
  default_workspace_id uuid,
  created_at timestamptz NOT NULL DEFAULT NOW(),
  updated_at timestamptz NOT NULL DEFAULT NOW()
);

CREATE TRIGGER trg_profiles_updated_at
  BEFORE UPDATE ON public.profiles
  FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();

-- Prevent non-superuser / client queries from escalating system_role
CREATE OR REPLACE FUNCTION public.prevent_role_escalation()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  IF current_user IN ('anon', 'authenticated') AND NEW.system_role IS DISTINCT FROM OLD.system_role THEN
    RAISE EXCEPTION 'Privilege escalation denied: system_role cannot be modified by client role';
  END IF;
  RETURN NEW;
END;
$$;

CREATE TRIGGER trg_profiles_no_escalation
  BEFORE UPDATE ON public.profiles
  FOR EACH ROW EXECUTE FUNCTION public.prevent_role_escalation();

-- Server-only credentials & session ledger (used when running in local PostgreSQL mode; zero RLS grant to anon/authenticated)
CREATE TABLE IF NOT EXISTS public.local_auth_credentials (
  user_id uuid PRIMARY KEY REFERENCES public.profiles(id) ON DELETE CASCADE,
  password_hash text NOT NULL,
  password_salt text NOT NULL,
  totp_secret_encrypted text,
  failed_login_attempts integer NOT NULL DEFAULT 0,
  locked_until timestamptz,
  reset_token_hash text,
  reset_expires_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT NOW(),
  updated_at timestamptz NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS public.local_auth_sessions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL REFERENCES public.profiles(id) ON DELETE CASCADE,
  token_hash text NOT NULL UNIQUE,
  mfa_verified boolean NOT NULL DEFAULT false,
  ip_address text,
  user_agent text,
  expires_at timestamptz NOT NULL,
  revoked_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_local_sessions_user ON public.local_auth_sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_local_sessions_token ON public.local_auth_sessions(token_hash);

-- -----------------------------------------------------------------------------
-- 2. WORKSPACES & WORKSPACE MEMBERS
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.workspaces (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name text NOT NULL,
  slug text NOT NULL UNIQUE,
  owner_id uuid NOT NULL REFERENCES public.profiles(id) ON DELETE CASCADE,
  is_personal boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT NOW(),
  updated_at timestamptz NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_workspaces_owner ON public.workspaces(owner_id);

CREATE TRIGGER trg_workspaces_updated_at
  BEFORE UPDATE ON public.workspaces
  FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();

CREATE TABLE IF NOT EXISTS public.workspace_members (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id uuid NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
  user_id uuid NOT NULL REFERENCES public.profiles(id) ON DELETE CASCADE,
  role text NOT NULL DEFAULT 'analyst' CHECK (role IN ('owner', 'admin', 'analyst', 'viewer')),
  created_at timestamptz NOT NULL DEFAULT NOW(),
  UNIQUE(workspace_id, user_id)
);
CREATE INDEX IF NOT EXISTS idx_ws_members_user ON public.workspace_members(user_id);
CREATE INDEX IF NOT EXISTS idx_ws_members_ws ON public.workspace_members(workspace_id);

-- -----------------------------------------------------------------------------
-- 3. INVESTIGATIONS, TARGETS, JOBS & PROVIDER EXECUTIONS
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.investigations (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id uuid NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
  created_by uuid NOT NULL REFERENCES public.profiles(id) ON DELETE CASCADE,
  title text NOT NULL,
  target_type text NOT NULL CHECK (target_type IN ('email', 'domain', 'ip', 'url', 'username', 'phone', 'hash', 'organization', 'file')),
  target_value text NOT NULL,
  normalized_target text NOT NULL,
  scope_purpose text NOT NULL,
  authorization_confirmed boolean NOT NULL DEFAULT true,
  external_disclosure_accepted boolean NOT NULL DEFAULT false,
  consented_providers text[] NOT NULL DEFAULT '{}',
  status text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'running', 'completed', 'partial', 'cancelled', 'failed')),
  summary_stats jsonb NOT NULL DEFAULT '{}'::jsonb,
  tags text[] NOT NULL DEFAULT '{}',
  started_at timestamptz,
  completed_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT NOW(),
  updated_at timestamptz NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_investigations_ws ON public.investigations(workspace_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_investigations_user ON public.investigations(created_by);
CREATE INDEX IF NOT EXISTS idx_investigations_type ON public.investigations(target_type);
CREATE INDEX IF NOT EXISTS idx_investigations_target ON public.investigations(normalized_target);

CREATE TRIGGER trg_investigations_updated_at
  BEFORE UPDATE ON public.investigations
  FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();

CREATE TABLE IF NOT EXISTS public.investigation_targets (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  investigation_id uuid NOT NULL REFERENCES public.investigations(id) ON DELETE CASCADE,
  workspace_id uuid NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
  target_type text NOT NULL,
  raw_input text NOT NULL,
  canonical_value text NOT NULL,
  metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_inv_targets_inv ON public.investigation_targets(investigation_id);

CREATE TABLE IF NOT EXISTS public.investigation_jobs (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  investigation_id uuid NOT NULL REFERENCES public.investigations(id) ON DELETE CASCADE,
  workspace_id uuid NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
  triggered_by uuid NOT NULL REFERENCES public.profiles(id) ON DELETE CASCADE,
  run_number integer NOT NULL DEFAULT 1,
  status text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'running', 'completed', 'partial', 'cancelled', 'failed')),
  worker_mode text NOT NULL DEFAULT 'inline' CHECK (worker_mode IN ('inline', 'redis_worker')),
  cancel_requested boolean NOT NULL DEFAULT false,
  error_message text,
  started_at timestamptz,
  completed_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT NOW(),
  updated_at timestamptz NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_inv_jobs_inv ON public.investigation_jobs(investigation_id);
CREATE INDEX IF NOT EXISTS idx_inv_jobs_status ON public.investigation_jobs(status);

CREATE TABLE IF NOT EXISTS public.provider_executions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  investigation_id uuid NOT NULL REFERENCES public.investigations(id) ON DELETE CASCADE,
  job_id uuid REFERENCES public.investigation_jobs(id) ON DELETE CASCADE,
  workspace_id uuid NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
  provider_id text NOT NULL,
  provider_name text NOT NULL,
  status text NOT NULL CHECK (status IN ('available', 'not_configured', 'running', 'completed', 'partial', 'rate_limited', 'failed', 'unsupported')),
  findings_count integer NOT NULL DEFAULT 0,
  duration_ms integer,
  rate_limit_remaining integer,
  rate_limit_reset_at timestamptz,
  error_code text,
  error_message text,
  queried_at timestamptz NOT NULL DEFAULT NOW(),
  observed_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_prov_exec_inv ON public.provider_executions(investigation_id);
CREATE INDEX IF NOT EXISTS idx_prov_exec_ws ON public.provider_executions(workspace_id, created_at DESC);

-- -----------------------------------------------------------------------------
-- 4. EVIDENCE SOURCES, FINDINGS, ENTITIES & RELATIONSHIPS (GRAPH)
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.evidence_sources (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id uuid NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
  investigation_id uuid REFERENCES public.investigations(id) ON DELETE CASCADE,
  provider_id text NOT NULL,
  source_name text NOT NULL,
  source_url text,
  source_type text NOT NULL DEFAULT 'api_response',
  content_hash text,
  queried_at timestamptz NOT NULL DEFAULT NOW(),
  observed_at timestamptz NOT NULL DEFAULT NOW(),
  bookmarked boolean NOT NULL DEFAULT false,
  citation_label text,
  metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_evidence_ws ON public.evidence_sources(workspace_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_evidence_inv ON public.evidence_sources(investigation_id);
CREATE INDEX IF NOT EXISTS idx_evidence_bookmarked ON public.evidence_sources(workspace_id, bookmarked) WHERE bookmarked = true;

CREATE TABLE IF NOT EXISTS public.findings (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id uuid NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
  investigation_id uuid NOT NULL REFERENCES public.investigations(id) ON DELETE CASCADE,
  evidence_source_id uuid REFERENCES public.evidence_sources(id) ON DELETE SET NULL,
  provider_id text NOT NULL,
  module text NOT NULL,
  feature_code text NOT NULL,
  category text NOT NULL,
  title text NOT NULL,
  summary text NOT NULL,
  severity text NOT NULL DEFAULT 'info' CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
  confidence text NOT NULL DEFAULT 'medium' CHECK (confidence IN ('confirmed', 'high', 'medium', 'low', 'unverified')),
  sensitivity text NOT NULL DEFAULT 'public' CHECK (sensitivity IN ('public', 'sensitive_redacted', 'restricted')),
  redacted_data jsonb,
  attributes jsonb NOT NULL DEFAULT '{}'::jsonb,
  tags text[] NOT NULL DEFAULT '{}',
  bookmarked boolean NOT NULL DEFAULT false,
  dedup_key text NOT NULL,
  observed_at timestamptz NOT NULL DEFAULT NOW(),
  queried_at timestamptz NOT NULL DEFAULT NOW(),
  created_at timestamptz NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_findings_inv ON public.findings(investigation_id);
CREATE INDEX IF NOT EXISTS idx_findings_ws ON public.findings(workspace_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_findings_attrs ON public.findings USING GIN (attributes);

CREATE TABLE IF NOT EXISTS public.entities (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id uuid NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
  investigation_id uuid REFERENCES public.investigations(id) ON DELETE CASCADE,
  entity_type text NOT NULL CHECK (entity_type IN ('domain', 'ip', 'asn', 'url', 'public_profile', 'organization', 'email', 'phone', 'file_hash', 'certificate', 'evidence_source')),
  canonical_value text NOT NULL,
  label text NOT NULL,
  confidence text NOT NULL DEFAULT 'medium' CHECK (confidence IN ('confirmed', 'high', 'medium', 'low', 'unverified')),
  attributes jsonb NOT NULL DEFAULT '{}'::jsonb,
  layout_position jsonb,
  first_seen_at timestamptz NOT NULL DEFAULT NOW(),
  last_seen_at timestamptz NOT NULL DEFAULT NOW(),
  created_at timestamptz NOT NULL DEFAULT NOW(),
  UNIQUE(workspace_id, entity_type, canonical_value)
);
CREATE INDEX IF NOT EXISTS idx_entities_ws ON public.entities(workspace_id);
CREATE INDEX IF NOT EXISTS idx_entities_inv ON public.entities(investigation_id);

CREATE TABLE IF NOT EXISTS public.entity_relationships (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id uuid NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
  investigation_id uuid REFERENCES public.investigations(id) ON DELETE CASCADE,
  source_entity_id uuid NOT NULL REFERENCES public.entities(id) ON DELETE CASCADE,
  target_entity_id uuid NOT NULL REFERENCES public.entities(id) ON DELETE CASCADE,
  relationship_type text NOT NULL,
  source_provider text NOT NULL,
  evidence_source_id uuid REFERENCES public.evidence_sources(id) ON DELETE SET NULL,
  confidence text NOT NULL DEFAULT 'medium' CHECK (confidence IN ('confirmed', 'high', 'medium', 'low', 'unverified')),
  verification_status text NOT NULL DEFAULT 'automated' CHECK (verification_status IN ('automated', 'analyst_verified', 'disputed', 'coincidental_match')),
  observed_at timestamptz NOT NULL DEFAULT NOW(),
  metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT NOW(),
  UNIQUE(workspace_id, source_entity_id, target_entity_id, relationship_type, source_provider)
);
CREATE INDEX IF NOT EXISTS idx_rel_ws ON public.entity_relationships(workspace_id);
CREATE INDEX IF NOT EXISTS idx_rel_inv ON public.entity_relationships(investigation_id);

-- -----------------------------------------------------------------------------
-- 5. CASES, CASE INVESTIGATIONS, NOTES & REPORTS
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.cases (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id uuid NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
  owner_id uuid NOT NULL REFERENCES public.profiles(id) ON DELETE CASCADE,
  title text NOT NULL,
  description text NOT NULL DEFAULT '',
  scope_notes text NOT NULL DEFAULT '',
  authorization_notes text NOT NULL DEFAULT '',
  status text NOT NULL DEFAULT 'active' CHECK (status IN ('draft', 'active', 'completed', 'archived')),
  tags text[] NOT NULL DEFAULT '{}',
  timeline_events jsonb NOT NULL DEFAULT '[]'::jsonb,
  graph_layout jsonb,
  created_at timestamptz NOT NULL DEFAULT NOW(),
  updated_at timestamptz NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_cases_ws ON public.cases(workspace_id, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_cases_owner ON public.cases(owner_id);

CREATE TRIGGER trg_cases_updated_at
  BEFORE UPDATE ON public.cases
  FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();

CREATE TABLE IF NOT EXISTS public.case_investigations (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  case_id uuid NOT NULL REFERENCES public.cases(id) ON DELETE CASCADE,
  investigation_id uuid NOT NULL REFERENCES public.investigations(id) ON DELETE CASCADE,
  workspace_id uuid NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
  added_by uuid NOT NULL REFERENCES public.profiles(id) ON DELETE CASCADE,
  created_at timestamptz NOT NULL DEFAULT NOW(),
  UNIQUE(case_id, investigation_id)
);
CREATE INDEX IF NOT EXISTS idx_case_inv_case ON public.case_investigations(case_id);

CREATE TABLE IF NOT EXISTS public.case_notes (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  case_id uuid NOT NULL REFERENCES public.cases(id) ON DELETE CASCADE,
  workspace_id uuid NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
  author_id uuid NOT NULL REFERENCES public.profiles(id) ON DELETE CASCADE,
  content text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT NOW(),
  updated_at timestamptz NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_case_notes_case ON public.case_notes(case_id, created_at DESC);

CREATE TABLE IF NOT EXISTS public.reports (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id uuid NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
  created_by uuid NOT NULL REFERENCES public.profiles(id) ON DELETE CASCADE,
  case_id uuid REFERENCES public.cases(id) ON DELETE SET NULL,
  investigation_id uuid REFERENCES public.investigations(id) ON DELETE SET NULL,
  title text NOT NULL,
  scope_summary text NOT NULL DEFAULT '',
  report_payload jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_reports_ws ON public.reports(workspace_id, created_at DESC);

CREATE TABLE IF NOT EXISTS public.report_exports (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  report_id uuid NOT NULL REFERENCES public.reports(id) ON DELETE CASCADE,
  workspace_id uuid NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
  exported_by uuid NOT NULL REFERENCES public.profiles(id) ON DELETE CASCADE,
  format text NOT NULL CHECK (format IN ('pdf', 'json', 'csv', 'stix', 'graph_svg')),
  byte_size integer NOT NULL DEFAULT 0,
  checksum_sha256 text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_report_exports_report ON public.report_exports(report_id);

-- -----------------------------------------------------------------------------
-- 6. PROVIDER CONFIG, IOC TAGGING, AUTHORIZED ASSETS, USAGE, AUDIT & RETENTION
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.provider_configuration (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id uuid NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
  provider_id text NOT NULL,
  enabled boolean NOT NULL DEFAULT true,
  daily_quota_limit integer,
  notes text,
  updated_by uuid REFERENCES public.profiles(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT NOW(),
  updated_at timestamptz NOT NULL DEFAULT NOW(),
  UNIQUE(workspace_id, provider_id)
);

CREATE TABLE IF NOT EXISTS public.ioc_entries (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id uuid NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
  created_by uuid NOT NULL REFERENCES public.profiles(id) ON DELETE CASCADE,
  indicator_type text NOT NULL CHECK (indicator_type IN ('ip', 'domain', 'url', 'hash_sha256', 'hash_sha1', 'hash_md5', 'email')),
  indicator_value text NOT NULL,
  classification text NOT NULL DEFAULT 'suspicious' CHECK (classification IN ('malicious', 'suspicious', 'benign_infra', 'informational', 'false_positive')),
  tags text[] NOT NULL DEFAULT '{}',
  source_label text NOT NULL DEFAULT 'Analyst Workspace IOC',
  notes text NOT NULL DEFAULT '',
  created_at timestamptz NOT NULL DEFAULT NOW(),
  UNIQUE(workspace_id, indicator_type, indicator_value)
);
CREATE INDEX IF NOT EXISTS idx_ioc_ws_val ON public.ioc_entries(workspace_id, indicator_value);

CREATE TABLE IF NOT EXISTS public.authorized_assets (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id uuid NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
  added_by uuid NOT NULL REFERENCES public.profiles(id) ON DELETE CASCADE,
  asset_type text NOT NULL CHECK (asset_type IN ('domain', 'ip', 'cidr', 'url')),
  asset_value text NOT NULL,
  ownership_attestation text NOT NULL,
  verified_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT NOW(),
  UNIQUE(workspace_id, asset_type, asset_value)
);

CREATE TABLE IF NOT EXISTS public.usage_events (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id uuid NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
  user_id uuid REFERENCES public.profiles(id) ON DELETE SET NULL,
  provider_id text NOT NULL,
  event_type text NOT NULL,
  units integer NOT NULL DEFAULT 1,
  status text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_usage_ws_date ON public.usage_events(workspace_id, created_at DESC);

CREATE TABLE IF NOT EXISTS public.audit_events (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id uuid REFERENCES public.workspaces(id) ON DELETE CASCADE,
  actor_id uuid REFERENCES public.profiles(id) ON DELETE SET NULL,
  action text NOT NULL,
  resource_type text NOT NULL,
  resource_id text,
  ip_address text,
  metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_audit_ws_date ON public.audit_events(workspace_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_actor ON public.audit_events(actor_id, created_at DESC);

CREATE TABLE IF NOT EXISTS public.retention_policies (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id uuid NOT NULL UNIQUE REFERENCES public.workspaces(id) ON DELETE CASCADE,
  investigation_retention_days integer NOT NULL DEFAULT 90 CHECK (investigation_retention_days BETWEEN 1 AND 3650),
  audit_retention_days integer NOT NULL DEFAULT 365 CHECK (audit_retention_days BETWEEN 7 AND 3650),
  auto_redact_geolocation boolean NOT NULL DEFAULT true,
  auto_hard_delete_expired boolean NOT NULL DEFAULT true,
  updated_by uuid REFERENCES public.profiles(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT NOW(),
  updated_at timestamptz NOT NULL DEFAULT NOW()
);
