-- =============================================================================
-- SENTINEL OSINT — SHARED RATE LIMITS MIGRATION (0007)
-- Request counts shared by every server instance. Keys are hashed, so no IP address
-- or user ID is stored, and no client role can read or change the table.
-- =============================================================================

CREATE TABLE public.rate_limit_buckets (
  bucket_key text PRIMARY KEY,
  hits timestamptz[] NOT NULL,   -- allowed requests still inside the window
  allowed boolean NOT NULL,      -- outcome of the latest request
  expires_at timestamptz NOT NULL
);
CREATE INDEX idx_rate_limit_expires ON public.rate_limit_buckets(expires_at);

REVOKE ALL ON public.rate_limit_buckets FROM anon, authenticated;
ALTER TABLE public.rate_limit_buckets ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.rate_limit_buckets FORCE ROW LEVEL SECURITY;

-- Same service-owner access as 0003, for managed hosts without BYPASSRLS
DO $$
BEGIN
  IF current_user NOT IN ('anon', 'authenticated') THEN
    EXECUTE format(
      'CREATE POLICY service_owner_full_access ON public.rate_limit_buckets FOR ALL TO %I USING (true) WITH CHECK (true)',
      current_user
    );
  END IF;
END
$$;
