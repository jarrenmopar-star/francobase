-- FrancoBase Neon bootstrap — ONE-TIME, run as the Neon project owner
-- BEFORE pg_restore. Creates the platform roles, extensions and schemas
-- the dump's GRANTs reference (pg_dump does not dump role definitions).
--
-- Usage (from the VM; passwords come from env, never from this file):
--   psql "$NEON_DIRECT_URL" -v auth_pw="$FB_AUTHENTICATOR_PASSWORD" \
--     -v app_pw="$FB_APP_DB_PASSWORD" -v repl_pw="$FB_REPL_PASSWORD" \
--     -f sql/neon-bootstrap.sql
-- Passwords must be URL-safe (A-Za-z0-9-_ only, 32+ chars): they also go
-- into a Postgres URI (PostgREST db-uri) and into Render env vars.
--
-- No superuser operations here: no CREATE DATABASE, no postgres role.
-- REPLICATION is NOT set here — it is probed separately by
-- bin/neon-restore.sh (stock Postgres gates REPLICATION behind superuser;
-- Neon may or may not allow it. If the probe fails, realtime cannot run
-- pg_recvlogical and stays down; the rest of the stack is unaffected).
-- The publication is NOT created here either (its tables don't exist
-- until after the restore) — see sql/neon-grants-fixup.sql.
-- Run with ON_ERROR_STOP off: a failing optional extension (e.g.
-- pg_stat_statements, if Neon ever drops it) must not abort role setup.
-- The restore script verifies the REQUIRED pieces afterwards.

CREATE EXTENSION IF NOT EXISTS citext;
CREATE EXTENSION IF NOT EXISTS vector;
CREATE EXTENSION IF NOT EXISTS pg_stat_statements;

CREATE SCHEMA IF NOT EXISTS auth;
CREATE SCHEMA IF NOT EXISTS francobase;
CREATE SCHEMA IF NOT EXISTS jobs;
CREATE SCHEMA IF NOT EXISTS storage;
CREATE SCHEMA IF NOT EXISTS vectors;
CREATE SCHEMA IF NOT EXISTS webhooks;
CREATE SCHEMA IF NOT EXISTS audit;

-- Roles (same pattern as core/setup-db.js ensureRole, adapted for Neon:
-- no superuser, passwords from psql variables).
-- NOTE: psql does NOT interpolate :'var' inside a dollar-quoted DO block,
-- so the CREATE ROLEs here set NO password — the top-level ALTER ROLEs
-- below (where :'var' does interpolate) set the passwords. The DO block
-- only handles the idempotent existence check.
DO $$ BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'authenticator') THEN
    CREATE ROLE authenticator LOGIN;
  END IF;
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'francobase_app') THEN
    CREATE ROLE francobase_app LOGIN;
  END IF;
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'francobase_repl') THEN
    CREATE ROLE francobase_repl LOGIN;
  END IF;
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'anon') THEN
    CREATE ROLE anon NOLOGIN;
  END IF;
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'authenticated') THEN
    CREATE ROLE authenticated NOLOGIN;
  END IF;
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'service_role') THEN
    CREATE ROLE service_role NOLOGIN;
  END IF;
END $$;
ALTER ROLE authenticator WITH PASSWORD :'auth_pw';
ALTER ROLE francobase_app WITH PASSWORD :'app_pw';
ALTER ROLE francobase_repl WITH PASSWORD :'repl_pw';

-- Memberships: PostgREST (authenticator) and the core (francobase_app)
-- SET ROLE into the three client roles per request / per query.
GRANT anon, authenticated, service_role TO authenticator;
GRANT anon, authenticated, service_role TO francobase_app;

-- Statement timeout (mirrors migration 005 safeguards): pg_dump does
-- NOT carry ALTER ROLE ... SET settings, so without this the Neon roles
-- have no query timeout and a runaway query runs unbounded.
ALTER ROLE authenticator SET statement_timeout = '10s';
ALTER ROLE francobase_app SET statement_timeout = '10s';
ALTER ROLE anon SET statement_timeout = '10s';
ALTER ROLE authenticated SET statement_timeout = '10s';
ALTER ROLE service_role SET statement_timeout = '10s';

CREATE TABLE IF NOT EXISTS francobase.applied_migrations (
  file TEXT PRIMARY KEY,
  applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
