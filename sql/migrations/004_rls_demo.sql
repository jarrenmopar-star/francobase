-- FrancoBase 004 — RLS demo table (reference implementation, 2026-12-04).
-- Proves PostgREST's per-request security context: SET LOCAL ROLE +
-- request.jwt.claims, with the pool state reset between requests.
-- Policy: a row is visible/writable only to the user whose JWT sub
-- matches its owner. service_role bypasses RLS (operator path).
-- This table is the pattern future user-data tables should copy.
CREATE TABLE IF NOT EXISTS public.rls_demo (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  owner TEXT NOT NULL,
  content TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

ALTER TABLE public.rls_demo ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS rls_demo_select ON public.rls_demo;
CREATE POLICY rls_demo_select ON public.rls_demo FOR SELECT TO authenticated
  USING (owner = COALESCE(NULLIF(current_setting('request.jwt.claims', true), ''), '{}')::jsonb ->> 'sub');

DROP POLICY IF EXISTS rls_demo_insert ON public.rls_demo;
CREATE POLICY rls_demo_insert ON public.rls_demo FOR INSERT TO authenticated
  WITH CHECK (owner = COALESCE(NULLIF(current_setting('request.jwt.claims', true), ''), '{}')::jsonb ->> 'sub');

DROP POLICY IF EXISTS rls_demo_update ON public.rls_demo;
CREATE POLICY rls_demo_update ON public.rls_demo FOR UPDATE TO authenticated
  USING (owner = COALESCE(NULLIF(current_setting('request.jwt.claims', true), ''), '{}')::jsonb ->> 'sub')
  WITH CHECK (owner = COALESCE(NULLIF(current_setting('request.jwt.claims', true), ''), '{}')::jsonb ->> 'sub');

DROP POLICY IF EXISTS rls_demo_delete ON public.rls_demo;
CREATE POLICY rls_demo_delete ON public.rls_demo FOR DELETE TO authenticated
  USING (owner = COALESCE(NULLIF(current_setting('request.jwt.claims', true), ''), '{}')::jsonb ->> 'sub');

REVOKE ALL ON public.rls_demo FROM anon;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.rls_demo TO authenticated;
GRANT ALL ON public.rls_demo TO service_role;
