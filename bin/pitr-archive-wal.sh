#!/bin/sh
# FrancoBase PITR — WAL archive_command helper.
#
# postgresql.conf:
#   wal_level = replica
#   archive_mode = on
#   archive_command = 'FB_WAL_ARCHIVE_DIR=/var/backups/francobase/wal sh /path/to/pitr-archive-wal.sh %p %f'
#   (via sh: git checkouts/uploads may not preserve the exec bit)
#   archive_timeout = 60        # bounds RPO to ~60s of WAL
#
# Postgres trusts exit 0 as "this segment is durably archived" and may then
# recycle the original. So: copy with fsync to a temp name, rename into
# place, and NEVER report success for a partial or conflicting file.
# An existing identical file is success (retry after a crash); an existing
# DIFFERENT file with the same name is a hard failure — overwriting it
# would silently corrupt every restore that needs that segment.
set -eu
umask 077
SRC="${1:?usage: pitr-archive-wal.sh %p %f}"
NAME="${2:?usage: pitr-archive-wal.sh %p %f}"
DIR="${FB_WAL_ARCHIVE_DIR:?set FB_WAL_ARCHIVE_DIR to the WAL archive directory}"

# %f is a bare filename: 24 hex chars, optionally .history / .backup /
# .partial. Anything with a slash or dot-dot is not Postgres talking.
case "$NAME" in
  */*|*..*|'') echo "archive-wal: refusing suspicious name '$NAME'" >&2; exit 1;;
esac
base="${NAME%%.*}"
case "$base" in
  *[!0-9A-Fa-f]*) echo "archive-wal: refusing non-hex WAL name '$NAME'" >&2; exit 1;;
esac
[ "${#base}" -eq 24 ] || { echo "archive-wal: refusing WAL name '$NAME' (want 24 hex chars)" >&2; exit 1; }
[ -f "$SRC" ] || { echo "archive-wal: source '$SRC' missing" >&2; exit 1; }
[ -s "$SRC" ] || { echo "archive-wal: source '$SRC' is empty" >&2; exit 1; }

mkdir -p "$DIR"
DEST="$DIR/$NAME"
sha() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}'; else shasum -a 256 "$1" | awk '{print $1}'; fi; }

if [ -f "$DEST" ]; then
  if [ "$(sha "$SRC")" = "$(sha "$DEST")" ]; then exit 0; fi
  echo "archive-wal: CONFLICT — $DEST exists with different contents; refusing to overwrite" >&2
  exit 1
fi

TMP="$DIR/.tmp.$NAME.$$"
trap 'rm -f "$TMP"' EXIT INT TERM
dd if="$SRC" of="$TMP" bs=1048576 conv=fsync status=none
# Verify the copy before it becomes the archive of record.
[ "$(sha "$SRC")" = "$(sha "$TMP")" ] || { echo "archive-wal: copy verification failed for $NAME" >&2; exit 1; }
mv "$TMP" "$DEST"
trap - EXIT INT TERM
chmod 600 "$DEST"
exit 0
