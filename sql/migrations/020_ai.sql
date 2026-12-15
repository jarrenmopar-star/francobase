-- 020_ai.sql — AI-native layer: auto-embed trigger function. Idempotent.
CREATE SCHEMA IF NOT EXISTS ai;
CREATE OR REPLACE FUNCTION ai.auto_embed() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER AS $$
DECLARE
  text_col text := TG_ARGV[0];
  id_col text := TG_ARGV[1];
  content text;
  rec_id text;
BEGIN
  content := to_jsonb(NEW) ->> text_col;
  rec_id := to_jsonb(NEW) ->> id_col;
  IF content IS NULL OR length(trim(content)) = 0 OR rec_id IS NULL THEN
    RETURN NEW;
  END IF;
  INSERT INTO vectors.pending (source_table, record_id, content)
  VALUES (TG_TABLE_NAME, rec_id, content)
  ON CONFLICT (source_table, record_id)
  DO UPDATE SET content = EXCLUDED.content, status = 'pending', attempts = 0;
  RETURN NEW;
EXCEPTION WHEN OTHERS THEN
  RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION ai.auto_embed() FROM PUBLIC;
DO $$ BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'francobase_app') THEN
    EXECUTE 'GRANT USAGE ON SCHEMA ai TO francobase_app';
  END IF;
END $$;
