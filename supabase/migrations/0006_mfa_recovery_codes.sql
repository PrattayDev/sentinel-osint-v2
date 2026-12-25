-- =============================================================================
-- SENTINEL OSINT — MFA RECOVERY CODES MIGRATION (0006)
-- Single-use sign-in codes for analysts who lose their authenticator. Only hashes
-- are stored, and no client role can read the table.
-- =============================================================================

CREATE TABLE public.local_auth_recovery_codes (
  user_id uuid NOT NULL REFERENCES public.local_auth_credentials(user_id) ON DELETE CASCADE,
  code_hash text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT NOW(),
  PRIMARY KEY (user_id, code_hash)
);

REVOKE ALL ON public.local_auth_recovery_codes FROM anon, authenticated;
ALTER TABLE public.local_auth_recovery_codes ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.local_auth_recovery_codes FORCE ROW LEVEL SECURITY;

-- Same service-owner access as 0003, for managed hosts without BYPASSRLS
DO $$
BEGIN
  IF current_user NOT IN ('anon', 'authenticated') THEN
    EXECUTE format(
      'CREATE POLICY service_owner_full_access ON public.local_auth_recovery_codes FOR ALL TO %I USING (true) WITH CHECK (true)',
      current_user
    );
  END IF;
END
$$;
