-- 008 — audit trails: append-only logs with BEFORE/AFTER diffs (2026-12-04).
-- audit.log_change() is a generic trigger: TG_ARGV[0] is the primary-key
-- column. It records the JWT user_id (from request.jwt.claims when the
-- write came through PostgREST/queryAs; NULL for service writes with no
-- JWT context), the old/new row JSONB, and a per-column {old,new} diff
-- for UPDATEs. audit.logs is append-only for every app role (UPDATE and
-- DELETE revoked); only the postgres owner can prune it.
-- Attach to a table with: SELECT audit.attach_trigger('public','<table>','<pk>');
CREATE SCHEMA IF NOT EXISTS audit;

CREATE TABLE IF NOT EXISTS audit.logs (
  id bigserial PRIMARY KEY,
  table_name TEXT NOT NULL,
  operation TEXT NOT NULL,  -- INSERT|UPDATE|DELETE
  record_id TEXT NOT NULL DEFAULT '',
  user_id TEXT,              -- JWT sub, NULL when no JWT context
  old_data JSONB,
  new_data JSONB,
  diff JSONB,                -- {col: {old, new}} for changed columns (UPDATE)
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS audit_logs_table_idx ON audit.logs (table_name, created_at DESC);
-- 2026-12-04 fix (found by the live realtime test): the trigger function
-- runs with the CALLER's privileges, so writers need USAGE on the audit
-- schema or every INSERT into a trigger-attached table fails with
-- "permission denied for schema audit" (broke relay writes to ram).
GRANT USAGE ON SCHEMA audit TO francobase_app, service_role, authenticated, anon;
REVOKE UPDATE, DELETE ON audit.logs FROM francobase_app, anon, authenticated, service_role;
-- 2026-12-04 fix #2 (found by the live audit test): the trigger runs
-- with the CALLER's privileges, so EVERY role that writes to an audited
-- table needs INSERT on audit.logs + USAGE on its sequence — otherwise a
-- normal user's INSERT into an audited table fails. Append-only is
-- enforced by the REVOKE above, not by denying INSERT.
GRANT SELECT, INSERT ON audit.logs TO francobase_app, service_role, authenticated, anon;
GRANT USAGE, SELECT ON SEQUENCE audit.logs_id_seq TO francobase_app, service_role, authenticated, anon;

CREATE OR REPLACE FUNCTION audit.log_change() RETURNS trigger AS $$
DECLARE
  claims JSONB;
  uid TEXT := NULL;
  d JSONB := '{}'::jsonb;
  k TEXT;
  old_j JSONB;
  new_j JSONB;
BEGIN
  BEGIN
    claims := current_setting('request.jwt.claims', true)::jsonb;
    uid := claims->>'sub';
  EXCEPTION WHEN OTHERS THEN uid := NULL; END;
  IF TG_OP = 'UPDATE' THEN
    old_j := row_to_json(OLD)::jsonb;
    new_j := row_to_json(NEW)::jsonb;
    FOR k IN SELECT jsonb_object_keys(new_j) LOOP
      IF old_j->k IS DISTINCT FROM new_j->k THEN
        d := d || jsonb_build_object(k, jsonb_build_object('old', old_j->k, 'new', new_j->k));
      END IF;
    END LOOP;
  END IF;
  INSERT INTO audit.logs (table_name, operation, record_id, user_id, old_data, new_data, diff)
  VALUES (
    TG_TABLE_NAME,
    TG_OP,
    COALESCE((row_to_json(COALESCE(NEW, OLD))->>(TG_ARGV[0])), ''),
    uid,
    CASE WHEN TG_OP = 'INSERT' THEN NULL ELSE row_to_json(OLD)::jsonb END,
    CASE WHEN TG_OP = 'DELETE' THEN NULL ELSE row_to_json(NEW)::jsonb END,
    CASE WHEN TG_OP = 'UPDATE' THEN d ELSE NULL END
  );
  RETURN COALESCE(NEW, OLD);
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION audit.attach_trigger(p_schema TEXT, p_table TEXT, p_pk TEXT) RETURNS void AS $$
BEGIN
  EXECUTE format('DROP TRIGGER IF EXISTS audit_%s ON %I.%I', p_table, p_schema, p_table);
  EXECUTE format('CREATE TRIGGER audit_%s AFTER INSERT OR UPDATE OR DELETE ON %I.%I FOR EACH ROW EXECUTE FUNCTION audit.log_change(%L)',
    p_table, p_schema, p_table, p_pk);
END;
$$ LANGUAGE plpgsql;

-- Proof: audit the keys table (platform keys are sensitive) and ram.
SELECT audit.attach_trigger('public', 'keys', 'key');
SELECT audit.attach_trigger('public', 'ram', 'pointer');
