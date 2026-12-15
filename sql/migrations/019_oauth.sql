-- 019_oauth.sql — OAuth identities (Google first). Idempotent.
CREATE TABLE IF NOT EXISTS auth.identities (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  provider text NOT NULL,
  provider_id text NOT NULL,
  identity_data jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (provider, provider_id)
);
CREATE INDEX IF NOT EXISTS identities_user_idx ON auth.identities (user_id);
ALTER TABLE auth.identities ENABLE ROW LEVEL SECURITY;
-- No policies: service/app role only via gateway; anon/authenticated get nothing.
REVOKE ALL ON auth.identities FROM PUBLIC;
DO $$ BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
    EXECUTE 'REVOKE ALL ON auth.identities FROM anon';
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
    EXECUTE 'REVOKE ALL ON auth.identities FROM authenticated';
  END IF;
END $$;
DO $$ BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'francobase_app') THEN
    EXECUTE 'GRANT SELECT, INSERT, UPDATE, DELETE ON auth.identities TO francobase_app';
  END IF;
END $$;
DO $$ BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'francobase_app')
     AND NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname='auth' AND tablename='identities' AND policyname='identities_app_all') THEN
    EXECUTE 'CREATE POLICY identities_app_all ON auth.identities TO francobase_app USING (true) WITH CHECK (true)';
  END IF;
END $$;
