-- FrancoBase 002 — storage.objects metadata table + RLS (2026-12-04).
-- Replaces sidecar-only ownership: every stored file gets a DB row.
-- The core gateway runs storage checks AS the caller's role with the
-- caller's JWT claims injected (SET LOCAL ROLE + request.jwt.claims), so
-- Postgres itself enforces ownership. If Postgres rejects the row op,
-- the transfer is rejected. Sidecars are kept as a migration fallback.
-- NOTE: PostgREST db-schemas is "public" only, so storage.* is never
-- exposed via the REST API — the core gateway is the only gate.
CREATE SCHEMA IF NOT EXISTS storage;

CREATE TABLE IF NOT EXISTS storage.objects (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  bucket TEXT NOT NULL,
  path TEXT NOT NULL,
  owner TEXT NOT NULL,          -- JWT sub (uuid) of the uploader, or a role name for service uploads
  size BIGINT NOT NULL DEFAULT 0,
  mime TEXT,
  metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (bucket, path)
);
CREATE INDEX IF NOT EXISTS storage_objects_owner_idx ON storage.objects (owner);
CREATE INDEX IF NOT EXISTS storage_objects_bucket_idx ON storage.objects (bucket);

-- Claims helper: request.jwt.claims is set per-transaction by the gateway
-- (PostgREST does this natively; the core does it via set_config in
-- queryAs). Missing/empty claims -> '{}' -> sub NULL -> no ownership match.
ALTER TABLE storage.objects ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS storage_objects_select ON storage.objects;
CREATE POLICY storage_objects_select ON storage.objects FOR SELECT
  USING (
    bucket = 'public'
    OR owner = COALESCE(NULLIF(current_setting('request.jwt.claims', true), ''), '{}')::jsonb ->> 'sub'
  );

DROP POLICY IF EXISTS storage_objects_insert ON storage.objects;
CREATE POLICY storage_objects_insert ON storage.objects FOR INSERT TO authenticated
  WITH CHECK (
    owner = COALESCE(NULLIF(current_setting('request.jwt.claims', true), ''), '{}')::jsonb ->> 'sub'
  );

DROP POLICY IF EXISTS storage_objects_update ON storage.objects;
CREATE POLICY storage_objects_update ON storage.objects FOR UPDATE TO authenticated
  USING (owner = COALESCE(NULLIF(current_setting('request.jwt.claims', true), ''), '{}')::jsonb ->> 'sub')
  WITH CHECK (owner = COALESCE(NULLIF(current_setting('request.jwt.claims', true), ''), '{}')::jsonb ->> 'sub');

DROP POLICY IF EXISTS storage_objects_delete ON storage.objects;
CREATE POLICY storage_objects_delete ON storage.objects FOR DELETE TO authenticated
  USING (owner = COALESCE(NULLIF(current_setting('request.jwt.claims', true), ''), '{}')::jsonb ->> 'sub');

-- service_role bypasses RLS (operator/system path); the core's per-caller
-- checks run as anon/authenticated, so they are still policy-checked.
ALTER ROLE service_role WITH BYPASSRLS;

GRANT USAGE ON SCHEMA storage TO anon, authenticated, service_role, francobase_app;
GRANT SELECT ON storage.objects TO anon;
GRANT SELECT, INSERT, UPDATE, DELETE ON storage.objects TO authenticated;
GRANT ALL ON storage.objects TO service_role;
GRANT ALL ON storage.objects TO francobase_app;
