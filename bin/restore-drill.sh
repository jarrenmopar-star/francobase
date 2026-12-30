#!/bin/sh
# FrancoBase restore drill — prove the latest backup actually restores.
#
#   sh bin/restore-drill.sh                      # integrity checks only
#   FB_DRILL_DATABASE_URL=postgres://.../francobase_drill sh bin/restore-drill.sh
#
# Always: SHA-256 vs sidecar, pg_restore table-of-contents, counts
# manifest present. With FB_DRILL_DATABASE_URL: also restores into that
# scratch database and sanity-counts restored tables. The drill REFUSES
# any target whose database name does not contain drill/test/scratch —
# a restore drill must never be able to overwrite production.
# Run it monthly; an untested backup is a hope, not a backup.
set -eu
DIR="${FB_BACKUP_DIR:-$(cd "$(dirname "$0")/.." && pwd)/backups}"
DUMP="$DIR/latest.dump"
[ -f "$DUMP" ] || { echo "drill: no $DUMP — run bin/backup.sh first" >&2; exit 1; }

echo "=== 1. SHA-256 vs sidecar ==="
if [ -f "$DIR/latest.dump.sha256" ]; then
  expected="$(awk '{print $1}' "$DIR/latest.dump.sha256")"
  if command -v sha256sum >/dev/null 2>&1; then
    actual="$(sha256sum "$DUMP" | awk '{print $1}')"
  else
    actual="$(shasum -a 256 "$DUMP" | awk '{print $1}')"
  fi
  [ "$actual" = "$expected" ] || { echo "drill: SHA-256 MISMATCH — dump changed after backup" >&2; exit 1; }
  echo "ok: $actual"
else
  echo "drill: no sha256 sidecar (legacy backup) — re-run bin/backup.sh" >&2
  exit 1
fi

echo "=== 2. pg_restore table of contents ==="
entries="$(pg_restore --list "$DUMP" | grep -cv '^;' || true)"
[ "$entries" -gt 0 ] || { echo "drill: archive has no entries" >&2; exit 1; }
echo "ok: $entries archive entries"

echo "=== 3. counts manifest ==="
[ -f "$DIR/latest.counts.json" ] || { echo "drill: no latest.counts.json" >&2; exit 1; }
echo "ok: $(grep -c ':' "$DIR/latest.counts.json") manifest lines"

if [ -n "${FB_DRILL_DATABASE_URL:-}" ]; then
  dbname="$(printf '%s' "$FB_DRILL_DATABASE_URL" | sed 's/[?].*//' | sed 's|.*/||')"
  case "$dbname" in
    *drill*|*test*|*scratch*) ;;
    *) echo "drill: refusing target database '$dbname' — name must contain drill/test/scratch" >&2; exit 2;;
  esac
  echo "=== 4. restore into scratch database '$dbname' ==="
  pg_restore --no-owner --dbname="$FB_DRILL_DATABASE_URL" "$DUMP"
  tables="$(psql "$FB_DRILL_DATABASE_URL" -t -A -c \
    "SELECT count(*) FROM pg_tables WHERE schemaname NOT IN ('pg_catalog','information_schema')" \
    | tr -d ' \n')"
  [ "$tables" -gt 0 ] || { echo "drill: restore produced no tables" >&2; exit 1; }
  echo "ok: restored, $tables user tables present"
  echo "Compare per-table counts against $DIR/latest.counts.json before trusting it."
else
  echo "=== 4. scratch restore skipped (set FB_DRILL_DATABASE_URL to run it) ==="
fi
echo "drill: PASS"
