-- =============================================================================
-- SENTINEL OSINT — ROW LEVEL SECURITY (RLS) POLICIES MIGRATION (0002)
-- Enforces strict workspace & user isolation at the PostgreSQL engine layer
-- =============================================================================

-- Security-definer helper functions to avoid recursive RLS lookups on workspace_members
CREATE OR REPLACE FUNCTION public.is_workspace_member(target_ws uuid)
RETURNS boolean
LANGUAGE sql
SECURITY DEFINER
STABLE
SET search_path = public
AS $$
  SELECT EXISTS (
    SELECT 1
    FROM public.workspace_members wm
    WHERE wm.workspace_id = target_ws
      AND wm.user_id = auth.uid()
  );
$$;

CREATE OR REPLACE FUNCTION public.has_workspace_write_access(target_ws uuid)
RETURNS boolean
LANGUAGE sql
SECURITY DEFINER
STABLE
SET search_path = public
AS $$
  SELECT EXISTS (
    SELECT 1
    FROM public.workspace_members wm
    WHERE wm.workspace_id = target_ws
      AND wm.user_id = auth.uid()
      AND wm.role IN ('owner', 'admin', 'analyst')
  );
$$;

CREATE OR REPLACE FUNCTION public.is_workspace_admin(target_ws uuid)
RETURNS boolean
LANGUAGE sql
SECURITY DEFINER
STABLE
SET search_path = public
AS $$
  SELECT EXISTS (
    SELECT 1
    FROM public.workspace_members wm
    WHERE wm.workspace_id = target_ws
      AND wm.user_id = auth.uid()
      AND wm.role IN ('owner', 'admin')
  );
$$;

GRANT USAGE ON SCHEMA public TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.is_workspace_member(uuid) TO authenticated;
GRANT EXECUTE ON FUNCTION public.has_workspace_write_access(uuid) TO authenticated;
GRANT EXECUTE ON FUNCTION public.is_workspace_admin(uuid) TO authenticated;

-- Grant standard DML privileges to authenticated role (RLS restricts row visibility)
GRANT SELECT, INSERT, UPDATE, DELETE ON
  public.profiles,
  public.workspaces,
  public.workspace_members,
  public.investigations,
  public.investigation_targets,
  public.investigation_jobs,
  public.provider_executions,
  public.evidence_sources,
  public.findings,
  public.entities,
  public.entity_relationships,
  public.cases,
  public.case_investigations,
  public.case_notes,
  public.reports,
  public.report_exports,
  public.provider_configuration,
  public.ioc_entries,
  public.authorized_assets,
  public.usage_events,
  public.audit_events,
  public.retention_policies
TO authenticated;

-- Explicitly revoke any direct client access to local_auth_credentials & local_auth_sessions
REVOKE ALL ON public.local_auth_credentials FROM anon, authenticated;
REVOKE ALL ON public.local_auth_sessions FROM anon, authenticated;

-- Enable & Force RLS across every application table
ALTER TABLE public.local_auth_credentials ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.local_auth_credentials FORCE ROW LEVEL SECURITY;
ALTER TABLE public.local_auth_sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.local_auth_sessions FORCE ROW LEVEL SECURITY;

ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.profiles FORCE ROW LEVEL SECURITY;

ALTER TABLE public.workspaces ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.workspaces FORCE ROW LEVEL SECURITY;

ALTER TABLE public.workspace_members ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.workspace_members FORCE ROW LEVEL SECURITY;

ALTER TABLE public.investigations ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.investigations FORCE ROW LEVEL SECURITY;

ALTER TABLE public.investigation_targets ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.investigation_targets FORCE ROW LEVEL SECURITY;

ALTER TABLE public.investigation_jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.investigation_jobs FORCE ROW LEVEL SECURITY;

ALTER TABLE public.provider_executions ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.provider_executions FORCE ROW LEVEL SECURITY;

ALTER TABLE public.evidence_sources ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.evidence_sources FORCE ROW LEVEL SECURITY;

ALTER TABLE public.findings ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.findings FORCE ROW LEVEL SECURITY;

ALTER TABLE public.entities ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.entities FORCE ROW LEVEL SECURITY;

ALTER TABLE public.entity_relationships ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.entity_relationships FORCE ROW LEVEL SECURITY;

ALTER TABLE public.cases ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.cases FORCE ROW LEVEL SECURITY;

ALTER TABLE public.case_investigations ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.case_investigations FORCE ROW LEVEL SECURITY;

ALTER TABLE public.case_notes ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.case_notes FORCE ROW LEVEL SECURITY;

ALTER TABLE public.reports ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.reports FORCE ROW LEVEL SECURITY;

ALTER TABLE public.report_exports ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.report_exports FORCE ROW LEVEL SECURITY;

ALTER TABLE public.provider_configuration ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.provider_configuration FORCE ROW LEVEL SECURITY;

ALTER TABLE public.ioc_entries ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.ioc_entries FORCE ROW LEVEL SECURITY;

ALTER TABLE public.authorized_assets ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.authorized_assets FORCE ROW LEVEL SECURITY;

ALTER TABLE public.usage_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.usage_events FORCE ROW LEVEL SECURITY;

ALTER TABLE public.audit_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.audit_events FORCE ROW LEVEL SECURITY;

ALTER TABLE public.retention_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.retention_policies FORCE ROW LEVEL SECURITY;

-- -----------------------------------------------------------------------------
-- POLICIES
-- -----------------------------------------------------------------------------

-- Profiles: Users can only view/edit/delete their own profile
CREATE POLICY profiles_select_own ON public.profiles
  FOR SELECT TO authenticated USING (id = auth.uid());

CREATE POLICY profiles_insert_own ON public.profiles
  FOR INSERT TO authenticated WITH CHECK (id = auth.uid() AND system_role = 'analyst');

CREATE POLICY profiles_update_own ON public.profiles
  FOR UPDATE TO authenticated USING (id = auth.uid()) WITH CHECK (id = auth.uid());

CREATE POLICY profiles_delete_own ON public.profiles
  FOR DELETE TO authenticated USING (id = auth.uid());

-- Workspaces
CREATE POLICY workspaces_select_member ON public.workspaces
  FOR SELECT TO authenticated USING (owner_id = auth.uid() OR public.is_workspace_member(id));

CREATE POLICY workspaces_insert_owner ON public.workspaces
  FOR INSERT TO authenticated WITH CHECK (owner_id = auth.uid());

CREATE POLICY workspaces_update_admin ON public.workspaces
  FOR UPDATE TO authenticated USING (public.is_workspace_admin(id)) WITH CHECK (public.is_workspace_admin(id));

CREATE POLICY workspaces_delete_owner ON public.workspaces
  FOR DELETE TO authenticated USING (owner_id = auth.uid());

-- Workspace Members
CREATE POLICY ws_members_select ON public.workspace_members
  FOR SELECT TO authenticated USING (user_id = auth.uid() OR public.is_workspace_member(workspace_id));

CREATE POLICY ws_members_insert ON public.workspace_members
  FOR INSERT TO authenticated WITH CHECK (
    public.is_workspace_admin(workspace_id)
    OR EXISTS (SELECT 1 FROM public.workspaces w WHERE w.id = workspace_id AND w.owner_id = auth.uid())
  );

CREATE POLICY ws_members_delete ON public.workspace_members
  FOR DELETE TO authenticated USING (user_id = auth.uid() OR public.is_workspace_admin(workspace_id));

-- Investigations
CREATE POLICY investigations_select ON public.investigations
  FOR SELECT TO authenticated USING (public.is_workspace_member(workspace_id));

CREATE POLICY investigations_insert ON public.investigations
  FOR INSERT TO authenticated WITH CHECK (created_by = auth.uid() AND public.has_workspace_write_access(workspace_id));

CREATE POLICY investigations_update ON public.investigations
  FOR UPDATE TO authenticated USING (public.has_workspace_write_access(workspace_id)) WITH CHECK (public.has_workspace_write_access(workspace_id));

CREATE POLICY investigations_delete ON public.investigations
  FOR DELETE TO authenticated USING (created_by = auth.uid() OR public.is_workspace_admin(workspace_id));

-- Investigation Targets, Jobs, Provider Executions, Evidence, Findings, Entities, Relationships
CREATE POLICY inv_targets_all ON public.investigation_targets
  FOR ALL TO authenticated USING (public.is_workspace_member(workspace_id)) WITH CHECK (public.has_workspace_write_access(workspace_id));

CREATE POLICY inv_jobs_all ON public.investigation_jobs
  FOR ALL TO authenticated USING (public.is_workspace_member(workspace_id)) WITH CHECK (public.has_workspace_write_access(workspace_id));

CREATE POLICY prov_exec_all ON public.provider_executions
  FOR ALL TO authenticated USING (public.is_workspace_member(workspace_id)) WITH CHECK (public.has_workspace_write_access(workspace_id));

CREATE POLICY evidence_all ON public.evidence_sources
  FOR ALL TO authenticated USING (public.is_workspace_member(workspace_id)) WITH CHECK (public.has_workspace_write_access(workspace_id));

CREATE POLICY findings_all ON public.findings
  FOR ALL TO authenticated USING (public.is_workspace_member(workspace_id)) WITH CHECK (public.has_workspace_write_access(workspace_id));

CREATE POLICY entities_all ON public.entities
  FOR ALL TO authenticated USING (public.is_workspace_member(workspace_id)) WITH CHECK (public.has_workspace_write_access(workspace_id));

CREATE POLICY entity_rel_all ON public.entity_relationships
  FOR ALL TO authenticated USING (public.is_workspace_member(workspace_id)) WITH CHECK (public.has_workspace_write_access(workspace_id));

-- Cases & Case Investigations & Case Notes
CREATE POLICY cases_select ON public.cases
  FOR SELECT TO authenticated USING (public.is_workspace_member(workspace_id));

CREATE POLICY cases_insert ON public.cases
  FOR INSERT TO authenticated WITH CHECK (owner_id = auth.uid() AND public.has_workspace_write_access(workspace_id));

CREATE POLICY cases_update ON public.cases
  FOR UPDATE TO authenticated USING (public.has_workspace_write_access(workspace_id)) WITH CHECK (public.has_workspace_write_access(workspace_id));

CREATE POLICY cases_delete ON public.cases
  FOR DELETE TO authenticated USING (owner_id = auth.uid() OR public.is_workspace_admin(workspace_id));

CREATE POLICY case_inv_all ON public.case_investigations
  FOR ALL TO authenticated USING (public.is_workspace_member(workspace_id)) WITH CHECK (public.has_workspace_write_access(workspace_id));

CREATE POLICY case_notes_all ON public.case_notes
  FOR ALL TO authenticated USING (public.is_workspace_member(workspace_id)) WITH CHECK (author_id = auth.uid() AND public.has_workspace_write_access(workspace_id));

-- Reports & Report Exports
CREATE POLICY reports_select ON public.reports
  FOR SELECT TO authenticated USING (public.is_workspace_member(workspace_id));

CREATE POLICY reports_insert ON public.reports
  FOR INSERT TO authenticated WITH CHECK (created_by = auth.uid() AND public.has_workspace_write_access(workspace_id));

CREATE POLICY reports_delete ON public.reports
  FOR DELETE TO authenticated USING (created_by = auth.uid() OR public.is_workspace_admin(workspace_id));

CREATE POLICY report_exports_select ON public.report_exports
  FOR SELECT TO authenticated USING (public.is_workspace_member(workspace_id));

CREATE POLICY report_exports_insert ON public.report_exports
  FOR INSERT TO authenticated WITH CHECK (exported_by = auth.uid() AND public.has_workspace_write_access(workspace_id));

-- Provider Configuration, IOCs, Authorized Assets, Retention Policies
CREATE POLICY provider_cfg_select ON public.provider_configuration
  FOR SELECT TO authenticated USING (public.is_workspace_member(workspace_id));

CREATE POLICY provider_cfg_write ON public.provider_configuration
  FOR ALL TO authenticated USING (public.is_workspace_admin(workspace_id)) WITH CHECK (public.is_workspace_admin(workspace_id));

CREATE POLICY ioc_entries_all ON public.ioc_entries
  FOR ALL TO authenticated USING (public.is_workspace_member(workspace_id)) WITH CHECK (public.has_workspace_write_access(workspace_id));

CREATE POLICY authorized_assets_all ON public.authorized_assets
  FOR ALL TO authenticated USING (public.is_workspace_member(workspace_id)) WITH CHECK (public.is_workspace_admin(workspace_id));

CREATE POLICY retention_select ON public.retention_policies
  FOR SELECT TO authenticated USING (public.is_workspace_member(workspace_id));

CREATE POLICY retention_write ON public.retention_policies
  FOR ALL TO authenticated USING (public.is_workspace_admin(workspace_id)) WITH CHECK (public.is_workspace_admin(workspace_id));

-- Usage & Audit Events (Append + Read within workspace; no client DELETE/UPDATE on audit_events)
CREATE POLICY usage_select ON public.usage_events
  FOR SELECT TO authenticated USING (public.is_workspace_member(workspace_id));

CREATE POLICY usage_insert ON public.usage_events
  FOR INSERT TO authenticated WITH CHECK (public.is_workspace_member(workspace_id));

CREATE POLICY audit_select ON public.audit_events
  FOR SELECT TO authenticated USING (actor_id = auth.uid() OR (workspace_id IS NOT NULL AND public.is_workspace_admin(workspace_id)));

CREATE POLICY audit_insert ON public.audit_events
  FOR INSERT TO authenticated WITH CHECK (actor_id = auth.uid());
