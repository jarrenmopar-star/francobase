-- FrancoBase Neon grants fixup — run AFTER pg_restore, as the owner.
-- Re-applies the role-level grants from core/setup-db.js step 5 (the
-- dump carries most ACLs, but any GRANT that failed during restore —
-- e.g. because a role was created a moment too late — is repaired here),
-- plus the realtime publication guard and the replication reader's
-- SELECT grant (both need the tables to exist, so they live here, not
-- in the bootstrap). Idempotent: safe to re-run any time.
-- Usage: psql "$NEON_DIRECT_URL" -f sql/neon-grants-fixup.sql

GRANT USAGE ON SCHEMA public TO anon, authenticated, service_role;
GRANT USAGE ON SCHEMA auth TO francobase_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA auth TO francobase_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA auth TO francobase_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA auth GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO francobase_app;
REVOKE SELECT ON public.traps, public.bounty FROM anon;
REVOKE SELECT, INSERT, UPDATE, DELETE ON public.ram, public.traps, public.bounty, public.pulse, public.scents, public.drops, public.queue, public.keys, public.challenges FROM authenticated;
REVOKE USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public FROM authenticated;
GRANT ALL ON ALL TABLES IN SCHEMA public TO service_role;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO service_role;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON TABLES TO service_role;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO service_role;

-- Realtime: replication reader needs SELECT on published tables so
-- pgoutput emits row data (the module re-authorizes every row per
-- subscriber before broadcasting).
GRANT SELECT ON public.ram, public.traps, public.pulse TO francobase_repl;

-- Publication (also in the dump; guard keeps this idempotent).
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_publication WHERE pubname = 'fb_realtime') THEN
    CREATE PUBLICATION fb_realtime FOR TABLE public.ram, public.traps, public.pulse;
  END IF;
END $$;
