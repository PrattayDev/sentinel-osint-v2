-- =============================================================================
-- SENTINEL OSINT — MFA HARDENING MIGRATION (0005)
-- =============================================================================

ALTER TABLE public.local_auth_credentials
  -- A new secret waits here until confirmed, so the active authenticator keeps working
  ADD COLUMN pending_totp_secret_encrypted text,
  -- 30-second time step of the last accepted code, so a code cannot be used twice
  ADD COLUMN totp_last_used_step integer;
