-- =============================================================================
-- SENTINEL OSINT — SHARED GRAPH OWNERSHIP MIGRATION (0004)
-- Entities and relationships are unique per workspace but can be observed by many
-- investigations. Link tables record every observer, so a new run cannot take graph
-- data from an older one and deleting a run cannot destroy data another still uses.
-- =============================================================================

CREATE TABLE public.investigation_entities (
  investigation_id uuid NOT NULL REFERENCES public.investigations(id) ON DELETE CASCADE,
  entity_id uuid NOT NULL REFERENCES public.entities(id) ON DELETE CASCADE,
  workspace_id uuid NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
  created_at timestamptz NOT NULL DEFAULT NOW(),
  PRIMARY KEY (investigation_id, entity_id)
);
CREATE INDEX idx_inv_entities_entity ON public.investigation_entities(entity_id);
CREATE INDEX idx_inv_entities_ws ON public.investigation_entities(workspace_id);

CREATE TABLE public.investigation_relationships (
  investigation_id uuid NOT NULL REFERENCES public.investigations(id) ON DELETE CASCADE,
  relationship_id uuid NOT NULL REFERENCES public.entity_relationships(id) ON DELETE CASCADE,
  workspace_id uuid NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
  -- The evidence this investigation collected for the relationship
  evidence_source_id uuid REFERENCES public.evidence_sources(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT NOW(),
  PRIMARY KEY (investigation_id, relationship_id)
);
CREATE INDEX idx_inv_rels_relationship ON public.investigation_relationships(relationship_id);
CREATE INDEX idx_inv_rels_ws ON public.investigation_relationships(workspace_id);
CREATE INDEX idx_inv_rels_evidence ON public.investigation_relationships(evidence_source_id);

-- investigation_id on the shared rows now only records who saw them first
ALTER TABLE public.entities
  DROP CONSTRAINT entities_investigation_id_fkey,
  ADD CONSTRAINT entities_investigation_id_fkey
    FOREIGN KEY (investigation_id) REFERENCES public.investigations(id) ON DELETE SET NULL;
ALTER TABLE public.entity_relationships
  DROP CONSTRAINT entity_relationships_investigation_id_fkey,
  ADD CONSTRAINT entity_relationships_investigation_id_fkey
    FOREIGN KEY (investigation_id) REFERENCES public.investigations(id) ON DELETE SET NULL;

-- Row level security ----------------------------------------------------------
GRANT SELECT, INSERT, UPDATE, DELETE ON
  public.investigation_entities, public.investigation_relationships TO authenticated;

DO $$
DECLARE
  tbl text;
BEGIN
  FOREACH tbl IN ARRAY ARRAY['investigation_entities', 'investigation_relationships'] LOOP
    EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY', tbl);
    EXECUTE format('ALTER TABLE public.%I FORCE ROW LEVEL SECURITY', tbl);
    EXECUTE format('CREATE POLICY links_select ON public.%I FOR SELECT TO authenticated USING (public.is_workspace_member(workspace_id))', tbl);
    EXECUTE format('CREATE POLICY links_insert ON public.%I FOR INSERT TO authenticated WITH CHECK (public.has_workspace_write_access(workspace_id))', tbl);
    EXECUTE format('CREATE POLICY links_update ON public.%I FOR UPDATE TO authenticated USING (public.has_workspace_write_access(workspace_id)) WITH CHECK (public.has_workspace_write_access(workspace_id))', tbl);
    EXECUTE format('CREATE POLICY links_delete ON public.%I FOR DELETE TO authenticated USING (public.has_workspace_write_access(workspace_id))', tbl);
    -- Same service-owner access as 0003, for managed hosts without BYPASSRLS
    IF current_user NOT IN ('anon', 'authenticated') THEN
      EXECUTE format('CREATE POLICY service_owner_full_access ON public.%I FOR ALL TO %I USING (true) WITH CHECK (true)', tbl, current_user);
    END IF;
  END LOOP;
END
$$;

-- Backfill --------------------------------------------------------------------
INSERT INTO public.investigation_relationships
  (investigation_id, relationship_id, workspace_id, evidence_source_id)
SELECT investigation_id, id, workspace_id, evidence_source_id
FROM public.entity_relationships
WHERE investigation_id IS NOT NULL;

-- Relationship endpoints restore entities that a later run took from an older one
INSERT INTO public.investigation_entities (investigation_id, entity_id, workspace_id)
SELECT investigation_id, id, workspace_id FROM public.entities WHERE investigation_id IS NOT NULL
UNION
SELECT investigation_id, source_entity_id, workspace_id FROM public.entity_relationships WHERE investigation_id IS NOT NULL
UNION
SELECT investigation_id, target_entity_id, workspace_id FROM public.entity_relationships WHERE investigation_id IS NOT NULL;

-- Orphan cleanup --------------------------------------------------------------
-- Removes shared rows once no investigation refers to them. Rows are locked first so the
-- following DELETE sees links committed by a concurrent run. The workspace check stops a
-- forged link from removing another tenant's data through SECURITY DEFINER.
CREATE FUNCTION public.delete_orphaned_entities() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
BEGIN
  PERFORM 1 FROM public.entities e
  WHERE e.id IN (SELECT entity_id FROM removed) ORDER BY e.id FOR UPDATE;

  DELETE FROM public.entities e
  USING (SELECT DISTINCT entity_id, workspace_id FROM removed) x
  WHERE e.id = x.entity_id AND e.workspace_id = x.workspace_id
    AND NOT EXISTS (SELECT 1 FROM public.investigation_entities l WHERE l.entity_id = e.id);
  RETURN NULL;
END
$$;

CREATE FUNCTION public.delete_orphaned_relationships() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
BEGIN
  PERFORM 1 FROM public.entity_relationships r
  WHERE r.id IN (SELECT relationship_id FROM removed) ORDER BY r.id FOR UPDATE;

  DELETE FROM public.entity_relationships r
  USING (SELECT DISTINCT relationship_id, workspace_id FROM removed) x
  WHERE r.id = x.relationship_id AND r.workspace_id = x.workspace_id
    AND NOT EXISTS (SELECT 1 FROM public.investigation_relationships l WHERE l.relationship_id = r.id);
  RETURN NULL;
END
$$;

CREATE TRIGGER trg_delete_orphaned_entities
  AFTER DELETE ON public.investigation_entities
  REFERENCING OLD TABLE AS removed
  FOR EACH STATEMENT EXECUTE FUNCTION public.delete_orphaned_entities();
CREATE TRIGGER trg_delete_orphaned_relationships
  AFTER DELETE ON public.investigation_relationships
  REFERENCING OLD TABLE AS removed
  FOR EACH STATEMENT EXECUTE FUNCTION public.delete_orphaned_relationships();
