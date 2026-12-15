-- 012 — vector search: pgvector extension + tables (2026-12-04).
-- DEFENSIVE migration: pgvector is NOT shipped with apt postgres. If the
-- extension is unavailable this migration logs a NOTICE and skips —
-- setup-db must never fail on a missing optional extension. Install it
-- with: apt-get install -y postgresql-16-pgvector (then re-run setup-db).
-- Design: vectors.sources declares which text columns to embed;
-- vectors.enqueue_change() (trigger) queues changed rows in
-- vectors.pending; bin/vector-worker.js embeds them (via
-- FB_EMBEDDING_URL, an OpenAI-compatible /v1/embeddings endpoint) and
-- upserts vectors.docs. With no embedding provider configured the worker
-- leaves rows pending and says so — it never fakes embeddings.
DO $$
BEGIN
  BEGIN
    CREATE EXTENSION IF NOT EXISTS vector;
  EXCEPTION WHEN OTHERS THEN
    RAISE NOTICE 'pgvector unavailable, skipping vector tables: %', SQLERRM;
    RETURN;
  END;
  IF NOT EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'vector') THEN
    RAISE NOTICE 'pgvector extension not present, skipping vector tables';
    RETURN;
  END IF;

  CREATE SCHEMA IF NOT EXISTS vectors;

  CREATE TABLE IF NOT EXISTS vectors.sources (
    id bigserial PRIMARY KEY,
    source_table TEXT NOT NULL,
    text_column TEXT NOT NULL,
    pk_column TEXT NOT NULL,
    active BOOLEAN NOT NULL DEFAULT true,
    UNIQUE (source_table, text_column)
  );

  CREATE TABLE IF NOT EXISTS vectors.pending (
    id bigserial PRIMARY KEY,
    source_table TEXT NOT NULL,
    record_id TEXT NOT NULL,
    content TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'pending',  -- pending|failed|dead
    attempts INT NOT NULL DEFAULT 0,
    last_error TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (source_table, record_id)
  );

  CREATE TABLE IF NOT EXISTS vectors.docs (
    id bigserial PRIMARY KEY,
    source_table TEXT NOT NULL,
    record_id TEXT NOT NULL,
    content TEXT NOT NULL DEFAULT '',
    embedding vector(1536),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (source_table, record_id)
  );

  -- NOTE: the inner function uses dollar-fn quoting because this whole
  -- migration is itself a dollar-quoted DO block (nested same-tag
  -- quoting would terminate the outer block early).
  CREATE OR REPLACE FUNCTION vectors.enqueue_change() RETURNS trigger AS $fn$
  DECLARE
    pkval TEXT;
    txt TEXT;
  BEGIN
    pkval := (row_to_json(NEW)->>(TG_ARGV[0]));
    txt := (row_to_json(NEW)->>(TG_ARGV[1]));
    INSERT INTO vectors.pending (source_table, record_id, content)
      VALUES (TG_TABLE_NAME, COALESCE(pkval, ''), COALESCE(txt, ''))
      ON CONFLICT (source_table, record_id)
      DO UPDATE SET content = EXCLUDED.content, status = 'pending', created_at = now();
    RETURN NEW;
  END;
  $fn$ LANGUAGE plpgsql;

  GRANT USAGE ON SCHEMA vectors TO francobase_app, service_role;
  GRANT SELECT, INSERT, UPDATE, DELETE ON vectors.sources, vectors.pending, vectors.docs TO francobase_app;
  GRANT SELECT, INSERT, UPDATE ON vectors.pending TO service_role;
  GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA vectors TO francobase_app, service_role;
END $$;
