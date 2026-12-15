-- FrancoBase 014 — Storage v2: buckets table + public-bucket reads (2026-12-06).
-- Supabase Storage parity: buckets become real DB rows (public flag,
-- per-bucket size/mime limits, owner) instead of config.json entries.
-- Additive + idempotent: safe to run twice. Existing objects keep working:
-- 'public'/'private' are seeded, and any bucket name already referenced by
-- storage.objects is seeded too before the FK is added.
-- NOTE: PostgREST db-schemas is "public" only, so storage.* is never
-- exposed via the REST API — the core gateway (core/lib/storage.js) is the
-- only gate, running row ops AS the caller's role via queryAs.
CREATE SCHEMA IF NOT EXISTS storage;

CREATE TABLE IF NOT EXISTS storage.buckets (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  public BOOLEAN NOT NULL DEFAULT false,
  file_size_limit BIGINT,                 -- bytes; NULL = gateway default cap
  allowed_mime_types TEXT[],              -- NULL/empty = any; entries may be wildcards (image/*)
  owner TEXT,                             -- JWT sub of creator; NULL for seeded/system buckets
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Seed the two legacy config buckets. DO NOTHING on conflict so a later
-- operator change (e.g. making 'public' private) is never reverted by
-- re-running this migration.
INSERT INTO storage.buckets (id, name, public) VALUES ('public', 'public', true)
  ON CONFLICT (id) DO NOTHING;
INSERT INTO storage.buckets (id, name, public) VALUES ('private', 'private', false)
  ON CONFLICT (id) DO NOTHING;
-- Seed any other bucket already referenced by existing object rows so the
-- FK below can never fail on live data.
INSERT INTO storage.buckets (id, name, public)
  SELECT DISTINCT bucket, bucket, bucket = 'public' FROM storage.objects
  ON CONFLICT (id) DO NOTHING;

-- Objects must belong to a real bucket (Supabase has this FK). RESTRICT:
-- a bucket with objects cannot be deleted at the DB level; the gateway
-- enforces the same rule with a friendlier error and a service_role force
-- path that removes objects first.
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'storage_objects_bucket_fk') THEN
    ALTER TABLE storage.objects
      ADD CONSTRAINT storage_objects_bucket_fk
      FOREIGN KEY (bucket) REFERENCES storage.buckets (id) ON DELETE RESTRICT;
  END IF;
END $$;

-- Buckets RLS: bucket metadata (name/public/limits) is readable by anyone
-- who can reach the gateway (same as Supabase, where bucket rows are
-- listable with the anon key unless policies say otherwise); only the
-- owner may create/update/delete their bucket. Seeded buckets (owner NULL)
-- are therefore service_role-only to modify. service_role bypasses RLS
-- (ALTER ROLE in 002). The gateway additionally checks ownership in code
-- before any system-level (service_role) bucket operation.
ALTER TABLE storage.buckets ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS storage_buckets_select ON storage.buckets;
CREATE POLICY storage_buckets_select ON storage.buckets FOR SELECT
  TO anon, authenticated, service_role, francobase_app
  USING (true);

DROP POLICY IF EXISTS storage_buckets_insert ON storage.buckets;
CREATE POLICY storage_buckets_insert ON storage.buckets FOR INSERT
  TO authenticated
  WITH CHECK (
    owner = COALESCE(NULLIF(current_setting('request.jwt.claims', true), ''), '{}')::jsonb ->> 'sub'
  );

DROP POLICY IF EXISTS storage_buckets_update ON storage.buckets;
CREATE POLICY storage_buckets_update ON storage.buckets FOR UPDATE
  TO authenticated
  USING (owner = COALESCE(NULLIF(current_setting('request.jwt.claims', true), ''), '{}')::jsonb ->> 'sub')
  WITH CHECK (owner = COALESCE(NULLIF(current_setting('request.jwt.claims', true), ''), '{}')::jsonb ->> 'sub');

DROP POLICY IF EXISTS storage_buckets_delete ON storage.buckets;
CREATE POLICY storage_buckets_delete ON storage.buckets FOR DELETE
  TO authenticated
  USING (owner = COALESCE(NULLIF(current_setting('request.jwt.claims', true), ''), '{}')::jsonb ->> 'sub');

-- Objects SELECT: readable if the bucket is public (join, replacing the
-- hardcoded bucket = 'public' from 002) OR the caller owns the row.
-- INSERT/UPDATE/DELETE owner policies from 002 are unchanged.
DROP POLICY IF EXISTS storage_objects_select ON storage.objects;
CREATE POLICY storage_objects_select ON storage.objects FOR SELECT
  USING (
    EXISTS (SELECT 1 FROM storage.buckets b WHERE b.id = storage.objects.bucket AND b.public)
    OR owner = COALESCE(NULLIF(current_setting('request.jwt.claims', true), ''), '{}')::jsonb ->> 'sub'
  );

GRANT USAGE ON SCHEMA storage TO anon, authenticated, service_role, francobase_app;
GRANT SELECT ON storage.buckets TO anon, authenticated;
GRANT INSERT, UPDATE, DELETE ON storage.buckets TO authenticated;
GRANT ALL ON storage.buckets TO service_role;
GRANT ALL ON storage.buckets TO francobase_app;
-- Re-assert 002 object grants (idempotent).
GRANT SELECT ON storage.objects TO anon;
GRANT SELECT, INSERT, UPDATE, DELETE ON storage.objects TO authenticated;
GRANT ALL ON storage.objects TO service_role;
GRANT ALL ON storage.objects TO francobase_app;
