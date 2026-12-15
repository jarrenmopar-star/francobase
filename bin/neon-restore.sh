#!/bin/bash
# FrancoBase Neon restore — run from the VM after the Neon browser task
# reports the DIRECT connection string. Bootstrap (roles) -> probe
# replication -> pg_restore --no-owner -> grants fixup -> migration
# re-apply -> verify -> audit marker.
#
# The migration re-apply (step 5b) mirrors boot.sh's repair: the dump's
# CREATE POLICY / trigger / function statements can fail during restore
# (e.g. a PG 16 -> 18 difference), and without a re-apply the verify
# step would fail with no repair path. Files are verbatim copies of the
# local migrations in sql/migrations/. One expected failure on Neon:
# 002's ALTER ROLE service_role WITH BYPASSRLS is superuser-only and
# Neon owners are not superusers — it errors and the re-apply continues
# (ON_ERROR_STOP off). It only affects the rls_demo demo table: RLS is
# OFF on every real table, so service_role needs no bypass there.
#
# Required env (never echo them, never write them to a file):
#   NEON_DIRECT_URL            Neon direct (non-pooler) connection string, sslmode=require
#   FB_AUTHENTICATOR_PASSWORD  URL-safe, 32+ chars (must match Render env)
#   FB_APP_DB_PASSWORD         URL-safe, 32+ chars (must match Render env)
#   FB_REPL_PASSWORD           URL-safe, 32+ chars (must match Render env)
# The three passwords must be the SAME values the Render browser task puts
# in the Render env vars — generate them once and use them in both places.
# Logs go to move/neon-render/logs/ (no secrets in them).
set -u
MOVE="$(cd "$(dirname "$0")/.." && pwd)"
FB="$(cd "$MOVE/../.." && pwd)"
LOGDIR="$MOVE/logs"
mkdir -p "$LOGDIR"
TS="$(date -u +%Y%m%dT%H%M%SZ)"
LOG="$LOGDIR/restore-$TS.log"
: "${NEON_DIRECT_URL:?NEON_DIRECT_URL must be set}"
: "${FB_AUTHENTICATOR_PASSWORD:?FB_AUTHENTICATOR_PASSWORD must be set}"
: "${FB_APP_DB_PASSWORD:?FB_APP_DB_PASSWORD must be set}"
: "${FB_REPL_PASSWORD:?FB_REPL_PASSWORD must be set}"
# pg binaries: prefer a v18 client if one exists (Neon may be PG 18),
# else the vendored v16 client (restore of a v16 dump into v18 works).
PSQL=""
for c in "$(command -v psql || true)" "$FB/vendor/postgres/lib/postgresql/16/bin/psql"; do
  [ -n "$c" ] && [ -x "$c" ] && { PSQL="$c"; break; }
done
PGR=""
for c in "$(command -v pg_restore || true)" "$FB/vendor/postgres/lib/postgresql/16/bin/pg_restore"; do
  [ -n "$c" ] && [ -x "$c" ] && { PGR="$c"; break; }
done
[ -n "$PSQL" ] && [ -n "$PGR" ] || { echo "FATAL: psql/pg_restore not found"; exit 1; }
echo "psql: $PSQL ($("$PSQL" --version))"
echo "pg_restore: $PGR ($("$PGR" --version))"
echo "log: $LOG"
{
echo "=== 1. connectivity probe ==="
"$PSQL" "$NEON_DIRECT_URL" -t -A -c "SELECT version();" || { echo "FATAL: cannot connect to Neon"; exit 1; }
"$PSQL" "$NEON_DIRECT_URL" -t -A -c "SELECT current_user AS user, current_database() AS db;"
echo "=== 2. bootstrap (roles, extensions, schemas) ==="
"$PSQL" "$NEON_DIRECT_URL" -v auth_pw="$FB_AUTHENTICATOR_PASSWORD" -v app_pw="$FB_APP_DB_PASSWORD" -v repl_pw="$FB_REPL_PASSWORD" -f "$MOVE/sql/neon-bootstrap.sql"
echo "--- bootstrap rc=$? (non-zero is OK for optional extensions; required pieces are verified next) ---"
echo "=== 3. replication probe (does Neon allow REPLICATION?) ==="
"$PSQL" "$NEON_DIRECT_URL" -t -A -c "ALTER ROLE francobase_repl WITH REPLICATION;" 2>&1 | head -3
"$PSQL" "$NEON_DIRECT_URL" -t -A -c "SELECT rolname, rolreplication FROM pg_roles WHERE rolname IN (current_user, 'francobase_repl') ORDER BY 1;"
echo "=== 4. pg_restore --no-owner (dump: backups/latest.dump) ==="
"$PGR" --no-owner --dbname="$NEON_DIRECT_URL" "$FB/backups/latest.dump" 2>&1 | tee "$LOG"
RESTORE_RC=${PIPESTATUS[0]}
echo "--- pg_restore rc=$RESTORE_RC; error lines in log: $(grep -ci 'ERROR' "$LOG" || true) ---"
echo "=== 5. grants fixup ==="
"$PSQL" "$NEON_DIRECT_URL" -f "$MOVE/sql/neon-grants-fixup.sql"
echo "=== 5b. migration re-apply (policies/triggers/functions; mirrors boot.sh repair) ==="
for m in 002_storage.sql 004_rls_demo.sql 008_audit.sql 012_vectors.sql 013_auth_v2.sql 014_storage_v2.sql 015_vectors_search.sql 016_market.sql; do
  echo "--- re-applying $m (ON_ERROR_STOP off; BYPASSRLS error in 002 is expected on Neon) ---"
  "$PSQL" "$NEON_DIRECT_URL" -v ON_ERROR_STOP=off -f "$MOVE/sql/migrations/$m" > "$LOGDIR/restore-$TS.$m.log" 2>&1
  echo "--- $m done; error lines: $(grep -ci 'ERROR' "$LOGDIR/restore-$TS.$m.log" || true) (full log: $LOGDIR/restore-$TS.$m.log) ---"
  tail -3 "$LOGDIR/restore-$TS.$m.log"
done
echo "=== 6. verify ==="
NEON_DIRECT_URL="$NEON_DIRECT_URL" "$MOVE/bin/neon-verify.sh"
VERIFY_RC=$?
echo "--- verify rc=$VERIFY_RC ---"
echo "$VERIFY_RC" > "$LOGDIR/restore-$TS.verify-rc"
} 2>&1 | tee "$LOGDIR/restore-$TS.out"
# 7. Audit marker (after verify, so the count check sees exactly the
# manifest rows). pg_restore does not fire triggers, so without this the
# audit log has no record of the restore at all.
if [ "$(cat "$LOGDIR/restore-$TS.verify-rc" 2>/dev/null || echo 1)" = "0" ]; then
  "$PSQL" "$NEON_DIRECT_URL" -t -A -c "INSERT INTO audit.logs (table_name, operation, record_id, user_id, old_data, new_data, diff) VALUES ('__restore__', 'RESTORE', 'restore-$TS', NULL, NULL, jsonb_build_object('restored_at', now(), 'dump', 'backups/latest.dump'), NULL);" 2>&1 | tee -a "$LOGDIR/restore-$TS.out"
  echo "audit marker recorded (restore-$TS)" | tee -a "$LOGDIR/restore-$TS.out"
else
  echo "verify FAILED — audit marker skipped" | tee -a "$LOGDIR/restore-$TS.out"
fi
echo "restore run finished — full output: $LOGDIR/restore-$TS.out (restore log: $LOG)"
