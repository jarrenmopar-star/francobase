-- 015 — vector search + admin API grants (2026-12-06).
-- Additive + idempotent: safe to run repeatedly (setup-db applies each
-- migration file once via francobase.applied_migrations, but every
-- statement here also tolerates re-runs).
--
-- What this adds:
--   1. vectors.docs.metadata JSONB (012 had no metadata column; the
--      Supabase-style search/upsert API filters on it).
--   2. HNSW cosine index on vectors.docs.embedding (vector(1536)).
--   3. vectors.search(query_embedding, match_count, filter) — cosine
--      similarity search, NULL embeddings excluded. filter is metadata
--      containment (@>); the special keys source_table / record_id in
--      filter match those columns instead of metadata.
--   4. vectors.stats() — total / embedded / pending / failed / dead.
--   5. Re-grants: francobase_app had LOST USAGE on the webhooks, jobs
--      and francobase schemas (verified live 2026-12-06 — the grants in
--      007/009/010 were not in effect, so the webhook/job workers and
--      any admin API running as francobase_app failed with "permission
--      denied for schema"). This migration restores them and adds the
--      service_role grants the admin API needs.
--
-- vectors.search/stats are SECURITY DEFINER (owner: postgres, who runs
-- migrations) with a pinned search_path, so `authenticated` can call
-- search without holding direct SELECT on vectors.docs. NOTE: docs
-- have no owner column, so any authenticated caller can search all
-- docs — same exposure as granting SELECT. Per-user isolation would
-- need an owner column + filter (future migration).
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'vector') THEN
    RAISE NOTICE 'pgvector extension not present, skipping vector search objects';
    RETURN;
  END IF;

  ALTER TABLE vectors.docs
    ADD COLUMN IF NOT EXISTS metadata JSONB NOT NULL DEFAULT '{}'::jsonb;

  CREATE INDEX IF NOT EXISTS vectors_docs_embedding_hnsw_idx
    ON vectors.docs USING hnsw (embedding vector_cosine_ops);

  CREATE OR REPLACE FUNCTION vectors.search(
    query_embedding vector,
    match_count INT DEFAULT 10,
    filter JSONB DEFAULT '{}'::jsonb
  )
  RETURNS TABLE (
    id BIGINT,
    source_table TEXT,
    record_id TEXT,
    content TEXT,
    metadata JSONB,
    similarity DOUBLE PRECISION
  )
  LANGUAGE sql
  STABLE
  SECURITY DEFINER
  SET search_path = vectors, public, pg_temp
  AS $fn$
    SELECT d.id, d.source_table, d.record_id, d.content, d.metadata,
           1 - (d.embedding <=> query_embedding) AS similarity
    FROM vectors.docs d
    WHERE d.embedding IS NOT NULL
      AND (filter->>'source_table' IS NULL OR d.source_table = filter->>'source_table')
      AND (filter->>'record_id' IS NULL OR d.record_id = filter->>'record_id')
      AND d.metadata @> (COALESCE(filter, '{}'::jsonb) - 'source_table' - 'record_id')
    ORDER BY d.embedding <=> query_embedding
    LIMIT LEAST(GREATEST(COALESCE(match_count, 10), 1), 1000);
  $fn$;

  CREATE OR REPLACE FUNCTION vectors.stats()
  RETURNS TABLE (
    total_docs BIGINT,
    embedded BIGINT,
    pending BIGINT,
    failed BIGINT,
    dead BIGINT,
    dimensions INT
  )
  LANGUAGE sql
  STABLE
  SECURITY DEFINER
  SET search_path = vectors, public, pg_temp
  AS $fn$
    SELECT
      (SELECT count(*) FROM vectors.docs),
      (SELECT count(*) FROM vectors.docs WHERE embedding IS NOT NULL),
      (SELECT count(*) FROM vectors.pending WHERE status = 'pending'),
      (SELECT count(*) FROM vectors.pending WHERE status = 'failed'),
      (SELECT count(*) FROM vectors.pending WHERE status = 'dead'),
      1536;
  $fn$;

  GRANT USAGE ON SCHEMA vectors TO francobase_app, service_role, authenticated;
  GRANT SELECT, INSERT, UPDATE, DELETE ON vectors.sources, vectors.pending, vectors.docs TO francobase_app;
  GRANT SELECT, INSERT, UPDATE, DELETE ON vectors.sources, vectors.pending, vectors.docs TO service_role;
  GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA vectors TO francobase_app, service_role;
  GRANT EXECUTE ON FUNCTION vectors.search(vector, INT, JSONB) TO authenticated, service_role;
  GRANT EXECUTE ON FUNCTION vectors.stats() TO authenticated, service_role;
  REVOKE EXECUTE ON FUNCTION vectors.search(vector, INT, JSONB) FROM PUBLIC;
  REVOKE EXECUTE ON FUNCTION vectors.stats() FROM PUBLIC;
END $$;

-- Re-grants for the admin API + workers (see header). Mirrors 007/010,
-- plus service_role access to jobs (010 granted francobase_app only).
GRANT USAGE ON SCHEMA webhooks TO francobase_app, service_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON webhooks.subscriptions, webhooks.outbox, webhooks.deliveries TO francobase_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON webhooks.subscriptions, webhooks.outbox, webhooks.deliveries TO service_role;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA webhooks TO francobase_app, service_role;

GRANT USAGE ON SCHEMA jobs TO francobase_app, service_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON jobs.queue, jobs.schedule TO francobase_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON jobs.queue, jobs.schedule TO service_role;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA jobs TO francobase_app, service_role;

GRANT USAGE ON SCHEMA francobase TO francobase_app, service_role;
GRANT SELECT ON francobase.applied_migrations TO francobase_app, service_role;
GRANT SELECT, INSERT, DELETE ON francobase.schema_migrations TO francobase_app;
GRANT USAGE, SELECT ON SEQUENCE francobase.schema_migrations_id_seq TO francobase_app;

GRANT USAGE ON SCHEMA audit TO francobase_app, service_role;
GRANT SELECT, INSERT ON audit.logs TO francobase_app, service_role;
GRANT USAGE, SELECT ON SEQUENCE audit.logs_id_seq TO francobase_app, service_role;
