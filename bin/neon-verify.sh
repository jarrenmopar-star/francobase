#!/bin/bash
# FrancoBase Neon verify — mirrors bin/verify-restore.sh, but against Neon.
# Usage: NEON_DIRECT_URL=... bin/neon-verify.sh
# Prints PASS/FAIL/WARN lines only (never the connection string).
# Hard checks (any FAIL -> exit 1): extensions, roles, proof row, RLS
# policies 8/8, vectors.docs, audit INSERT grants 4/4, publication,
# row counts vs the restored backup's manifest (WARN only, like local).
# The replication slot is INFO only: it exists only after the realtime
# module has run on Render — absence before deploy is expected.
set -u
MOVE="$(cd "$(dirname "$0")/.." && pwd)"
FB="$(cd "$MOVE/../.." && pwd)"
: "${NEON_DIRECT_URL:?NEON_DIRECT_URL must be set}"
PSQL=""
for c in "$(command -v psql || true)" "$FB/vendor/postgres/lib/postgresql/16/bin/psql"; do
  [ -n "$c" ] && [ -x "$c" ] && { PSQL="$c"; break; }
done
[ -n "$PSQL" ] || { echo "FATAL: psql not found"; exit 1; }
Q() { "$PSQL" "$NEON_DIRECT_URL" -t -A -c "$1" 2>/dev/null | tr -d ' \n'; }
FAIL=0
say() { [ "$2" = "ok" ] && echo "PASS $1" || { echo "FAIL $1"; FAIL=1; }; }
warn() { echo "WARN $1"; }
info() { echo "INFO $1"; }

echo "--- Neon server ---"
echo "version: $(Q "SELECT version();")"
echo "database: $(Q "SELECT current_database();") user: $(Q "SELECT current_user;")"
echo "--- extensions ---"
VE=$(Q "SELECT count(*) FROM pg_extension WHERE extname='vector'")
[ "$VE" = "1" ] && say "extension vector" ok || say "extension vector missing" bad
CE=$(Q "SELECT count(*) FROM pg_extension WHERE extname='citext'")
[ "$CE" = "1" ] && say "extension citext" ok || say "extension citext missing" bad
echo "--- roles ---"
for r in authenticator francobase_app francobase_repl anon authenticated service_role; do
  n=$(Q "SELECT count(*) FROM pg_roles WHERE rolname='$r'")
  [ "$n" = "1" ] && say "role $r" ok || say "role $r missing" bad
done
echo "--- replication capability ---"
info "owner rolreplication: $(Q "SELECT rolreplication FROM pg_roles WHERE rolname=current_user;")"
info "francobase_repl rolreplication: $(Q "SELECT rolreplication FROM pg_roles WHERE rolname='francobase_repl';")"
SL=$(Q "SELECT count(*) FROM pg_replication_slots WHERE slot_name='fb_realtime_slot'")
[ "$SL" = "1" ] && info "slot fb_realtime_slot exists (realtime has run)" || info "slot fb_realtime_slot absent (expected before the Render deploy)"
echo "--- restore wholeness ---"
PC=$(Q "SELECT count(*) FROM pg_policies WHERE tablename IN ('rls_demo','objects')")
[ "$PC" = "8" ] && say "RLS policies 8/8" ok || say "RLS policies $PC/8" bad
VD=$(Q "SELECT count(*) FROM information_schema.tables WHERE table_schema='vectors' AND table_name='docs'")
[ "$VD" = "1" ] && say "vectors.docs exists" ok || say "vectors.docs missing" bad
AG=$(Q "SELECT count(*) FROM information_schema.role_table_grants WHERE table_schema='audit' AND table_name='logs' AND privilege_type='INSERT' AND grantee IN ('francobase_app','service_role','authenticated','anon')")
[ "$AG" = "4" ] && say "audit INSERT grants (4 roles)" ok || say "audit INSERT grants $AG/4" bad
PR=$(Q "SELECT count(*) FROM ram WHERE pointer='ram_56a133928ea7'")
[ "$PR" = "1" ] && say "restore-proof row present" ok || say "restore-proof row missing" bad
PB=$(Q "SELECT count(*) FROM pg_publication WHERE pubname='fb_realtime'")
[ "$PB" = "1" ] && say "publication fb_realtime" ok || say "publication fb_realtime missing" bad
echo "--- row counts vs backup manifest ---"
MAN="$FB/backups/latest.counts.json"
if [ -f "$MAN" ]; then
  node -e "
const fs=require('fs');
const m=JSON.parse(fs.readFileSync('$MAN','utf8'));
for (const [k,v] of Object.entries(m)) console.log(k+'|'+v);
" 2>/dev/null | while IFS='|' read -r key expected; do
    case "$key" in
      objects) tbl="storage.objects";; audit_logs) tbl="audit.logs";; vectors_docs) tbl="vectors.docs";; *) tbl="$key";;
    esac
    got=$(Q "SELECT count(*) FROM $tbl" 2>/dev/null)
    [ -z "$got" ] && got=-1
    if [ "$got" = "$expected" ]; then echo "PASS counts $key=$got"; else warn "counts $key: manifest $expected, live $got"; fi
  done
else
  warn "no counts manifest ($MAN) — counts unchecked"
fi
[ "$FAIL" -eq 0 ] && echo "NEON VERIFY OK" || echo "NEON VERIFY FAILED"
exit "$FAIL"
