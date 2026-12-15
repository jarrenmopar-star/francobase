-- 022_passkeys.sql — WebAuthn credentials + challenges. Idempotent.
CREATE TABLE IF NOT EXISTS auth.passkey_credentials (
  id text PRIMARY KEY,               -- base64url credential id
  user_id uuid NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  public_key_jwk jsonb NOT NULL,
  sign_count bigint NOT NULL DEFAULT 0,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS auth.passkey_challenges (
  challenge text PRIMARY KEY,
  user_id uuid,
  purpose text NOT NULL,
  expires_at timestamptz NOT NULL DEFAULT now() + interval '5 minutes'
);
ALTER TABLE auth.passkey_credentials ENABLE ROW LEVEL SECURITY;
ALTER TABLE auth.passkey_challenges ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON auth.passkey_credentials, auth.passkey_challenges FROM PUBLIC;
DO $$ BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'francobase_app') THEN
    EXECUTE 'GRANT SELECT, INSERT, UPDATE, DELETE ON auth.passkey_credentials, auth.passkey_challenges TO francobase_app';
    IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname='auth'
                   AND tablename='passkey_credentials' AND policyname='passkey_app_all') THEN
      EXECUTE 'CREATE POLICY passkey_app_all ON auth.passkey_credentials TO francobase_app USING (true) WITH CHECK (true)';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname='auth'
                   AND tablename='passkey_challenges' AND policyname='passkey_ch_app_all') THEN
      EXECUTE 'CREATE POLICY passkey_ch_app_all ON auth.passkey_challenges TO francobase_app USING (true) WITH CHECK (true)';
    END IF;
  END IF;
END $$;
