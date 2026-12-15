-- 021_functions.sql — Edge Functions definitions. Idempotent.
CREATE SCHEMA IF NOT EXISTS functions;
CREATE TABLE IF NOT EXISTS functions.definitions (
  name text PRIMARY KEY CHECK (name ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
  code text NOT NULL,
  version int NOT NULL DEFAULT 1,
  verify_jwt boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE functions.definitions ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON functions.definitions FROM PUBLIC;
DO $$ BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'francobase_app') THEN
    EXECUTE 'GRANT SELECT, INSERT, UPDATE, DELETE ON functions.definitions TO francobase_app';
    IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname='functions'
                   AND tablename='definitions' AND policyname='definitions_app_all') THEN
      EXECUTE 'CREATE POLICY definitions_app_all ON functions.definitions TO francobase_app USING (true) WITH CHECK (true)';
    END IF;
  END IF;
END $$;
DO $$ BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'francobase_app') THEN
    EXECUTE 'GRANT USAGE ON SCHEMA functions TO francobase_app';
  END IF;
END $$;
