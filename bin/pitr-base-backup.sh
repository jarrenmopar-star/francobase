#!/bin/sh
# FrancoBase PITR — base backup, the anchor every WAL replay starts from.
#
#   DATABASE_URL=postgres://... sh bin/pitr-base-backup.sh
#
# Writes $FB_PITR_DIR/base-<UTC>/ containing base.tar.gz (+ pg_wal.tar.gz
# when streamed WAL is separate), SHA-256 sidecars and meta.env, then moves
# the `latest` symlink ONLY after the archive verifies. A partial or
# interrupted pg_basebackup never becomes `latest` and never deletes the
# previous good base. Schedule daily; archive WAL continuously with
# pitr-archive-wal.sh; restore with pitr-restore.sh.
#
# The connecting role needs REPLICATION (or superuser) and the server
# needs wal_level=replica, max_wal_senders>=1. Self-host only: hosted
# Postgres that does not expose WAL cannot do PITR, and this script will
# fail loudly there instead of pretending.
set -eu
umask 077
: "${DATABASE_URL:?set DATABASE_URL to your Postgres connection string}"
DIR="${FB_PITR_DIR:-$(cd "$(dirname "$0")/.." && pwd)/pitr}"
KEEP="${FB_PITR_KEEP:-3}"
case "$KEEP" in ''|*[!0-9]*|0) echo "pitr-base: FB_PITR_KEEP must be a positive number" >&2; exit 2;; esac
mkdir -p "$DIR"
TS="$(date -u +%Y%m%dT%H%M%SZ)"
NAME="base-$TS"
OUT="$DIR/$NAME"
TMP="$DIR/.tmp.$NAME.$$"
[ -e "$OUT" ] && { echo "pitr-base: $OUT already exists (same-second rerun?)" >&2; exit 1; }
mkdir -p "$TMP"
trap 'rm -rf "$TMP"' EXIT INT TERM

pg_basebackup --dbname="$DATABASE_URL" --pgdata="$TMP" \
  --format=tar --gzip --wal-method=stream --checkpoint=fast \
  --label="francobase-$TS" --progress

# A base backup pg_restore/tar cannot read is not a base backup.
[ -s "$TMP/base.tar.gz" ] || { echo "pitr-base: pg_basebackup produced no base.tar.gz" >&2; exit 1; }
tar -tzf "$TMP/base.tar.gz" > "$TMP/.listing"
grep -qx 'PG_VERSION' "$TMP/.listing" || { echo "pitr-base: base.tar.gz has no PG_VERSION — not a data directory" >&2; exit 1; }
# --format=tar writes backup_manifest as a SIBLING of base.tar.gz, never
# inside it (verified live against PG17, 2026-12-30 drill)
[ -s "$TMP/backup_manifest" ] || { echo "pitr-base: pg_basebackup produced no backup_manifest" >&2; exit 1; }
rm -f "$TMP/.listing"

for f in "$TMP"/*.tar.gz "$TMP/backup_manifest"; do
  if command -v sha256sum >/dev/null 2>&1; then
    (cd "$TMP" && sha256sum "$(basename "$f")") > "$f.sha256"
  else
    (cd "$TMP" && shasum -a 256 "$(basename "$f")") > "$f.sha256"
  fi
done
{
  printf 'label=francobase-%s\n' "$TS"
  printf 'created_utc=%s\n' "$TS"
  printf 'format=tar+gzip wal-method=stream\n'
} > "$TMP/meta.env"

mv "$TMP" "$OUT"
trap - EXIT INT TERM
ln -sfn "$OUT" "$DIR/latest"

# Prune old bases to the newest $KEEP. WAL is pruned separately and NEVER
# here: deleting WAL newer than the oldest retained base would silently
# shrink the recoverable window (see README retention rule).
ls -dt "$DIR"/base-* 2>/dev/null | tail -n "+$((KEEP + 1))" | while read -r old; do
  case "$old" in "$DIR"/base-*) rm -rf "$old";; esac
done
echo "pitr-base: $OUT (verified base.tar.gz, sha256 sidecars, latest updated)"
echo "pitr-base: recoverable window now starts at $TS — keep WAL from before this base until it ages out"
