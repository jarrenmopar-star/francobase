#!/bin/sh
# FrancoBase PITR — restore to a point in time.
#
#   sh bin/pitr-restore.sh 2026-12-30T06:30:00Z /srv/francobase_drill
#   FB_WAL_ARCHIVE_DIR=/var/backups/francobase/wal sh bin/pitr-restore.sh <time> <dest>
#
# Extracts the latest base backup (FB_PITR_BASE to pick another) into
# <dest>, verifies SHA-256 sidecars BEFORE extracting, rejects tar
# entries that escape <dest>, and writes recovery configuration:
# restore_command from the WAL archive, recovery_target_time exactly as
# given, promote on reaching it. It does NOT start Postgres — you review
# the config, then start it yourself on a port that cannot collide with
# production. That pause is deliberate.
#
# Safety rails:
#  - target time MUST carry a timezone (Z or +HH:MM); a naive time is how
#    you restore to the wrong hour and call it data loss.
#  - <dest> must be new/empty, and its name must contain drill/test/
#    scratch unless FB_PITR_ALLOW_PROD=1 — a PITR drill must never be
#    able to overwrite the live data directory by typo.
#  - an empty/missing WAL archive is a hard stop, not a silent
#    base-only restore dressed up as point-in-time.
set -eu
umask 077
TARGET="${1:?usage: pitr-restore.sh <ISO8601-with-timezone> <dest-dir>}"
DEST="${2:?usage: pitr-restore.sh <ISO8601-with-timezone> <dest-dir>}"
DIR="${FB_PITR_DIR:-$(cd "$(dirname "$0")/.." && pwd)/pitr}"
BASE="${FB_PITR_BASE:-$DIR/latest}"
WAL="${FB_WAL_ARCHIVE_DIR:-$DIR/wal}"

case "$TARGET" in
  *Z|*+[0-9][0-9]:[0-9][0-9]|*-[0-9][0-9]:[0-9][0-9]) ;;
  *) echo "pitr-restore: refusing naive target time '$TARGET' — include a timezone (e.g. 2026-12-30T06:30:00Z)" >&2; exit 2;;
esac
case "$TARGET" in
  [0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]*) ;;
  *) echo "pitr-restore: target '$TARGET' is not ISO8601 (YYYY-MM-DDTHH:MM:SS+TZ)" >&2; exit 2;;
esac
case "$DEST" in *"'"*) echo "pitr-restore: refusing dest with a single quote (config injection)" >&2; exit 2;; esac
case "$WAL" in *"'"*) echo "pitr-restore: refusing WAL dir with a single quote (config injection)" >&2; exit 2;; esac

if [ "${FB_PITR_ALLOW_PROD:-}" != "1" ]; then
  case "$(basename "$DEST")" in
    *drill*|*test*|*scratch*) ;;
    *) echo "pitr-restore: refusing dest '$DEST' — name must contain drill/test/scratch (or set FB_PITR_ALLOW_PROD=1 for a real disaster restore)" >&2; exit 2;;
  esac
fi
[ -d "$BASE" ] || { echo "pitr-restore: no base backup at $BASE — run pitr-base-backup.sh first" >&2; exit 1; }
[ -s "$BASE/base.tar.gz" ] || { echo "pitr-restore: $BASE/base.tar.gz missing/empty" >&2; exit 1; }
[ -d "$WAL" ] || { echo "pitr-restore: WAL archive $WAL missing — without WAL this is not PITR" >&2; exit 1; }
wal_count="$(ls "$WAL" 2>/dev/null | grep -cE '^[0-9A-Fa-f]{24}' || true)"
[ "$wal_count" -gt 0 ] || { echo "pitr-restore: WAL archive $WAL is empty — refusing base-only restore" >&2; exit 1; }
if [ -e "$DEST" ] && [ -n "$(ls -A "$DEST" 2>/dev/null)" ]; then
  echo "pitr-restore: dest $DEST is not empty — refusing to extract over existing data" >&2; exit 1
fi

sha() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}'; else shasum -a 256 "$1" | awk '{print $1}'; fi; }
for f in "$BASE"/*.tar.gz; do
  [ -f "$f.sha256" ] || { echo "pitr-restore: no sha256 sidecar for $f — unverified base, refusing" >&2; exit 1; }
  expected="$(awk '{print $1}' "$f.sha256")"
  [ "$(sha "$f")" = "$expected" ] || { echo "pitr-restore: SHA-256 MISMATCH on $f — base changed after backup" >&2; exit 1; }
  # Tar entries must stay inside DEST: no absolute paths, no ..
  if tar -tzf "$f" | grep -qE '^(/|\.\./|.*/\.\./)'; then
    echo "pitr-restore: $f contains escaping tar entries — refusing" >&2; exit 1
  fi
done
if [ -f "$BASE/backup_manifest" ]; then
  [ -f "$BASE/backup_manifest.sha256" ] || { echo "pitr-restore: backup_manifest has no sha256 sidecar — unverified, refusing" >&2; exit 1; }
  expected="$(awk '{print $1}' "$BASE/backup_manifest.sha256")"
  [ "$(sha "$BASE/backup_manifest")" = "$expected" ] || { echo "pitr-restore: SHA-256 MISMATCH on backup_manifest" >&2; exit 1; }
fi
echo "pitr-restore: base sidecars verified, $wal_count WAL segments available"

mkdir -p "$DEST"
chmod 700 "$DEST"
tar -xzf "$BASE/base.tar.gz" -C "$DEST"
if [ -s "$BASE/pg_wal.tar.gz" ]; then
  mkdir -p "$DEST/pg_wal"
  tar -xzf "$BASE/pg_wal.tar.gz" -C "$DEST/pg_wal"
fi
[ -f "$DEST/PG_VERSION" ] || { echo "pitr-restore: extracted base has no PG_VERSION — aborting, dest left for inspection" >&2; exit 1; }

# Recovery config. restore_command must FAIL (non-zero) for a missing
# segment so Postgres stops instead of skipping required WAL: plain cp
# does exactly that. Never use `cp ... || true` here.
# Postgres rejects a trailing Z in recovery_target_time (verified live
# PG17, 2026-12-30 drill) — normalize to +00:00 for the config file.
TARGET_PG="$TARGET"
case "$TARGET_PG" in *Z) TARGET_PG="${TARGET_PG%Z}+00:00";; esac
{
  printf "restore_command = 'cp %s/%%f %%p'\n" "$WAL"
  printf "recovery_target_time = '%s'\n" "$TARGET_PG"
  printf "recovery_target_timeline = 'latest'\n"
  printf "recovery_target_action = 'promote'\n"
} >> "$DEST/postgresql.auto.conf"
touch "$DEST/recovery.signal"
chmod 600 "$DEST/postgresql.auto.conf" "$DEST/recovery.signal"

echo "pitr-restore: staged $DEST for recovery to $TARGET"
echo "pitr-restore: NOT started. Review $DEST/postgresql.auto.conf, then start Postgres"
echo "pitr-restore: on a non-production port, e.g.: postgres -D $DEST -p 55432"
echo "pitr-restore: recovery promotes automatically at the target time; verify row"
echo "pitr-restore: counts against expectations BEFORE pointing any app at it."
