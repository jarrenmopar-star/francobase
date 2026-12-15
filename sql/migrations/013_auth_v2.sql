-- 013 — Auth v2 (Supabase Auth parity, 2026-12-06).
-- Additive + idempotent: safe to run repeatedly. Existing users are
-- backfilled as email-confirmed (they registered under v1, which had no
-- confirmation step) exactly once, when the column is first added — a
-- re-run never confirms a pending v2 signup.
-- The auth schema stays core-gated: francobase_app is the only role with
-- table grants; anon/authenticated/service_role get none (same as 001).

-- --- auth.users: Supabase-shaped profile columns ---
ALTER TABLE auth.users ADD COLUMN IF NOT EXISTS user_metadata JSONB NOT NULL DEFAULT '{}'::jsonb;
ALTER TABLE auth.users ADD COLUMN IF NOT EXISTS app_metadata JSONB NOT NULL DEFAULT '{}'::jsonb;
ALTER TABLE auth.users ADD COLUMN IF NOT EXISTS last_sign_in_at TIMESTAMPTZ;
ALTER TABLE auth.users ADD COLUMN IF NOT EXISTS banned_until TIMESTAMPTZ;
ALTER TABLE auth.users ADD COLUMN IF NOT EXISTS is_anonymous BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE auth.users ADD COLUMN IF NOT EXISTS phone TEXT;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM information_schema.columns
    WHERE table_schema = 'auth' AND table_name = 'users'
      AND column_name = 'email_confirmed_at'
  ) THEN
    ALTER TABLE auth.users ADD COLUMN email_confirmed_at TIMESTAMPTZ;
    -- v1 users were effectively confirmed at registration.
    UPDATE auth.users SET email_confirmed_at = created_at WHERE email IS NOT NULL;
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM information_schema.columns
    WHERE table_schema = 'auth' AND table_name = 'users'
      AND column_name = 'updated_at'
  ) THEN
    ALTER TABLE auth.users ADD COLUMN updated_at TIMESTAMPTZ;
    UPDATE auth.users SET updated_at = created_at;
    ALTER TABLE auth.users ALTER COLUMN updated_at SET DEFAULT now();
    ALTER TABLE auth.users ALTER COLUMN updated_at SET NOT NULL;
  END IF;
END $$;

-- Anonymous + passwordless (magic-link / admin-created) users have no
-- email and/or no password. CITEXT UNIQUE still allows many NULL emails.
ALTER TABLE auth.users ALTER COLUMN email DROP NOT NULL;
ALTER TABLE auth.users ALTER COLUMN password_hash DROP NOT NULL;

-- --- refresh tokens: session tracking for aal + reuse detection ---
ALTER TABLE auth.refresh_tokens ADD COLUMN IF NOT EXISTS session_id UUID;
ALTER TABLE auth.refresh_tokens ADD COLUMN IF NOT EXISTS aal TEXT NOT NULL DEFAULT 'aal1';
ALTER TABLE auth.refresh_tokens ADD COLUMN IF NOT EXISTS revoked_at TIMESTAMPTZ;

-- --- one-time tokens (recovery / confirmation / magic link / email change) ---
-- Only the SHA-256 hash is stored; the raw token lives in the emailed link
-- (or, for 6-digit codes, the hash is bound to user+purpose). Single-use
-- via used_at. new_email carries the pending address for email_change.
CREATE TABLE IF NOT EXISTS auth.one_time_tokens (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  purpose TEXT NOT NULL CHECK (purpose IN ('recovery', 'confirmation', 'magiclink', 'email_change')),
  token_hash TEXT NOT NULL UNIQUE,
  new_email CITEXT,
  expires_at TIMESTAMPTZ NOT NULL,
  used_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS one_time_tokens_user_idx ON auth.one_time_tokens(user_id, purpose);
CREATE INDEX IF NOT EXISTS one_time_tokens_expires_idx ON auth.one_time_tokens(expires_at);

-- --- outbound mail queue (core never sends mail; bin/mail-worker.py drains) ---
CREATE TABLE IF NOT EXISTS auth.mail_queue (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  to_email TEXT NOT NULL,
  subject TEXT NOT NULL,
  body_text TEXT NOT NULL,
  body_html TEXT,
  status TEXT NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'sending', 'sent', 'failed')),
  attempts INT NOT NULL DEFAULT 0,
  error TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  sent_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS mail_queue_status_idx ON auth.mail_queue(status, created_at);

-- --- MFA factors (TOTP). secret is AES-256-GCM ciphertext (core/lib/auth.js),
-- never the raw base32 secret. last_used_counter blocks code replay. ---
CREATE TABLE IF NOT EXISTS auth.mfa_factors (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  factor_type TEXT NOT NULL DEFAULT 'totp',
  friendly_name TEXT,
  secret TEXT NOT NULL,
  verified_at TIMESTAMPTZ,
  last_used_counter BIGINT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS mfa_factors_user_idx ON auth.mfa_factors(user_id);

-- --- grants: core (francobase_app) only ---
GRANT SELECT, INSERT, UPDATE, DELETE ON auth.one_time_tokens, auth.mail_queue, auth.mfa_factors TO francobase_app;
REVOKE ALL ON ALL TABLES IN SCHEMA auth FROM anon, authenticated, service_role;
