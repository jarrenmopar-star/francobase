#!/bin/sh
# FrancoBase backup — verified, self-describing, cron-friendly.
#
#   DATABASE_URL=postgres://... sh bin/backup.sh
#
# Writes into $FB_BACKUP_DIR (default: ./backups next to this repo):
#   francobase-<UTC>.dump            pg_dump custom format
#   francobase-<UTC>.dump.sha256     SHA-256 sidecar (bit-rot / tamper check)
#   francobase-<UTC>.dump.counts.json  per-table row counts (restore check)
#   latest.dump / latest.dump.sha256 / latest.counts.json  symlinks
#
# The dump is verified readable (pg_restore --list) BEFORE latest.* moves,
# so a failed backup never replaces a good one. Exit 0 only on a verified
# dump. Schedule it (cron/systemd timer) and watch GET /admin/backup/verify.
set -eu
umask 077
: "${DATABASE_URL:?set DATABASE_URL to your Postgres connection string}"
DIR="${FB_BACKUP_DIR:-$(cd "$(dirname "$0")/.." && pwd)/backups}"
KEEP="${FB_BACKUP_KEEP:-7}"
case "$KEEP" in ''|*[!0-9]*) echo "backup: FB_BACKUP_KEEP must be a number" >&2; exit 2;; esac
mkdir -p "$DIR"
TS="$(date -u +%Y%m%dT%H%M%SZ)"
OUT="$DIR/francobase-$TS.dump"
TMP="$OUT.tmp.$$"
trap 'rm -f "$TMP"' EXIT INT TERM

pg_dump --format=custom --no-owner --dbname="$DATABASE_URL" --file="$TMP"
# A dump pg_restore cannot list is not a backup.
pg_restore --list "$TMP" >/dev/null
mv "$TMP" "$OUT"
trap - EXIT INT TERM

if command -v sha256sum >/dev/null 2>&1; then
  (cd "$DIR" && sha256sum "$(basename "$OUT")") > "$OUT.sha256"
else
  (cd "$DIR" && shasum -a 256 "$(basename "$OUT")") > "$OUT.sha256"
fi

# Counts manifest: exact row count per user table (cap 500 tables), so a
# restore can be checked table-by-table. Best-effort: a counts failure
# warns but never invalidates the verified dump.
COUNTS="$OUT.counts.json"
if command -v psql >/dev/null 2>&1; then
  TABLES="$(psql "$DATABASE_URL" -t -A -c \
    "SELECT schemaname || '.' || tablename FROM pg_tables
      WHERE schemaname NOT IN ('pg_catalog','information_schema')
      ORDER BY 1 LIMIT 500" 2>/dev/null || true)"
  {
    printf '{\n'
    first=1
    for t in $TABLES; do
      schema="${t%%.*}"; table="${t#*.}"
      c="$(psql "$DATABASE_URL" -t -A -c \
        "SELECT count(*) FROM \"$schema\".\"$table\"" 2>/dev/null | tr -d ' \n' || true)"
      case "$c" in ''|*[!0-9-]*) c=-1;; esac
      [ "$first" -eq 1 ] || printf ',\n'
      printf '  "%s": %s' "$t" "$c"
      first=0
    done
    printf '\n}\n'
  } > "$COUNTS" 2>/dev/null || echo "backup: counts manifest failed (non-fatal)" >&2
else
  echo "backup: psql not found, counts manifest skipped" >&2
fi

ln -sfn "$OUT" "$DIR/latest.dump"
ln -sfn "$OUT.sha256" "$DIR/latest.dump.sha256"
[ -f "$COUNTS" ] && ln -sfn "$COUNTS" "$DIR/latest.counts.json"

# Prune to the newest $KEEP dumps (and their sidecars/manifests).
ls -t "$DIR"/francobase-*.dump 2>/dev/null | tail -n "+$((KEEP + 1))" | while read -r old; do
  rm -f "$old" "$old.sha256" "$old.counts.json"
done
echo "backup: $OUT (verified, sha256 sidecar + counts manifest written)"
