#!/bin/sh
# Guard-matrix tests for bin/pitr-drill.sh — run WITHOUT Postgres.
# Fake stub binaries let the port/dir guards be tested on their own
# merits instead of passing vacuously on the missing-binary exit.
set -u
SCRIPT="$(cd "$(dirname "$0")/.." && pwd)/bin/pitr-drill.sh"
pass=0; fail=0
expect() { # name expected_exit env-assignments...
  name="$1"; exp="$2"; shift 2
  env "$@" sh "$SCRIPT" >/tmp/td.out 2>/tmp/td.err; rc=$?
  if [ "$rc" = "$exp" ]; then pass=$((pass+1)); echo "ok: $name (exit $rc)"
  else fail=$((fail+1)); echo "FAIL: $name expected $exp got $rc"; cat /tmp/td.err; fi
}
d="$(mktemp -d)"
fakebin="$d/fakebin"; mkdir -p "$fakebin"
for c in initdb postgres pg_ctl psql pg_basebackup; do
  printf '#!/bin/sh\nexit 0\n' > "$fakebin/$c"; chmod +x "$fakebin/$c"
done
# missing binaries -> 2, clear message
expect "missing binaries" 2 FB_PG_BIN="$d" FB_PITR_DRILL_DIR="$d/drillx"
grep -qi 'not found' /tmp/td.err && { pass=$((pass+1)); echo "ok: missing-binary message"; } || { fail=$((fail+1)); echo "FAIL: missing-binary message"; }
# port guards (fake binaries present, so these test the guard itself)
expect "port 5432 refused" 2 FB_PG_BIN="$fakebin" FB_PITR_DRILL_PORT=5432 FB_PITR_DRILL_DIR="$d/drillx"
expect "privileged port refused" 2 FB_PG_BIN="$fakebin" FB_PITR_DRILL_PORT=80 FB_PITR_DRILL_DIR="$d/drillx"
expect "non-numeric port refused" 2 FB_PG_BIN="$fakebin" FB_PITR_DRILL_PORT=abc FB_PITR_DRILL_DIR="$d/drillx"
# dir guards
mkdir "$d/scratchpad"
expect "non-drill dir name refused" 2 FB_PG_BIN="$fakebin" FB_PITR_DRILL_DIR="$d/scratchpad"
mkdir "$d/mydrill"; echo x > "$d/mydrill/f"
expect "non-empty drill dir refused" 2 FB_PG_BIN="$fakebin" FB_PITR_DRILL_DIR="$d/mydrill"
mkdir "$d/livedrill"; echo 16 > "$d/livedrill/PG_VERSION"
expect "live data dir refused" 2 FB_PG_BIN="$fakebin" FB_PITR_DRILL_DIR="$d/livedrill"
echo x > "$d/filedrill"
expect "file as drill dir refused" 2 FB_PG_BIN="$fakebin" FB_PITR_DRILL_DIR="$d/filedrill"
expect "root dir refused" 2 FB_PG_BIN="$fakebin" FB_PITR_DRILL_DIR="/"
rm -rf "$d"
echo "pass=$pass fail=$fail"
[ "$fail" -eq 0 ]
