-- 018_hygiene.sql — hide pg_stat_statements views from API roles so
-- PostgREST follow-privileges OpenAPI never advertises them.
-- Idempotent; safe when the extension/views do not exist.
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_views WHERE schemaname='public' AND viewname='pg_stat_statements') THEN
    REVOKE ALL ON public.pg_stat_statements FROM PUBLIC, anon, authenticated;
  END IF;
  IF EXISTS (SELECT 1 FROM pg_views WHERE schemaname='public' AND viewname='pg_stat_statements_info') THEN
    REVOKE ALL ON public.pg_stat_statements_info FROM PUBLIC, anon, authenticated;
  END IF;
END $$;
