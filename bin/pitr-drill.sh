#!/bin/sh
# FrancoBase PITR — live end-to-end drill against a real local Postgres.
#
# One command, self-contained, never touches a production cluster:
#   sh bin/pitr-drill.sh
#
# Exits 0 only after a full verified pass: base backup -> WAL archive ->
# point-in-time restore -> marker verification.
set -eu
umask 077

REPO="$(cd "$(dirname "$0")/.." && pwd)"
BIN="$REPO/bin"

# --- locate Postgres binaries ---------------------------------------------
PG_BIN="${FB_PG_BIN:-}"
pg_bin_ok() {
  for c in initdb postgres pg_ctl psql pg_basebackup; do
    [ -x "$1/$c" ] || return 1
  done
}
if [ -z "$PG_BIN" ]; then
  # a dir only counts if it holds ALL five: /usr/bin often has psql alone
  for c in initdb postgres pg_ctl psql pg_basebackup; do
    if command -v "$c" >/dev/null 2>&1; then
      d="$(dirname "$(command -v "$c")")"
      if pg_bin_ok "$d"; then PG_BIN="$d"; break; fi
    fi
  done
fi
if [ -z "$PG_BIN" ]; then
  for d in /usr/lib/postgresql/*/bin; do
    if pg_bin_ok "$d"; then PG_BIN="$d"; break; fi
  done
fi
for c in initdb postgres pg_ctl psql pg_basebackup; do
  if [ -z "$PG_BIN" ] || [ ! -x "$PG_BIN/$c" ]; then
    echo "pitr-drill: Postgres binaries not found (need $c). Install postgresql (server + client) and re-run, or set FB_PG_BIN." >&2
    exit 2
  fi
done
INITDB="$PG_BIN/initdb"; POSTGRES="$PG_BIN/postgres"; PG_CTL="$PG_BIN/pg_ctl"
PSQL="$PG_BIN/psql"; PGBASEBACKUP="$PG_BIN/pg_basebackup"

# --- work dir -------------------------------------------------------------
PORT="${FB_PITR_DRILL_PORT:-}"
if [ -z "$PORT" ]; then
  PORT=$((55000 + ($$ % 5000)))
fi
case "$PORT" in ''|*[!0-9]*) echo "pitr-drill: bad port '$PORT'" >&2; exit 2;; esac
if [ "$PORT" -eq 5432 ] || [ "$PORT" -lt 1024 ]; then
  echo "pitr-drill: refusing port $PORT (must be a high non-production port, never 5432)" >&2
  exit 2
fi

DRILL="${FB_PITR_DRILL_DIR:-}"
if [ -z "$DRILL" ]; then
  DRILL="$(mktemp -d "${TMPDIR:-/tmp}/pitr-drill.XXXXXX")"
fi
case "$DRILL" in "/"|"" ) echo "pitr-drill: refusing unsafe drill dir '$DRILL'" >&2; exit 2;; esac
case "$DRILL" in *drill*) ;; *) echo "pitr-drill: drill dir name must contain 'drill': '$DRILL'" >&2; exit 2;; esac
# refuse existing non-empty
if [ -e "$DRILL" ]; then
  if [ -d "$DRILL" ]; then
    if [ -n "$(ls -A "$DRILL" 2>/dev/null)" ]; then
      # allow if it's a leftover from this run? No: refuse non-empty always.
      if [ -f "$DRILL/PG_VERSION" ]; then
        echo "pitr-drill: refusing '$DRILL' — looks like a live data dir (PG_VERSION present, not created by this run)" >&2
        exit 2
      fi
      echo "pitr-drill: refusing non-empty drill dir '$DRILL'" >&2
      exit 2
    fi
  else
    echo "pitr-drill: '$DRILL' exists and is not a directory" >&2
    exit 2
  fi
fi
mkdir -p "$DRILL"
chmod 700 "$DRILL"

# root handling
RUNAS=""
if [ "$(id -u)" = "0" ]; then
  if id postgres >/dev/null 2>&1; then
    RUNAS="postgres"
  else
    echo "pitr-drill: running as root but no 'postgres' user exists; install postgresql or run as postgres user" >&2
    exit 2
  fi
fi
asuser() {
  if [ -n "$RUNAS" ]; then
    if command -v runuser >/dev/null 2>&1; then runuser -u "$RUNAS" -- "$@"; else su -s /bin/sh "$RUNAS" -c "$*"; fi
  else
    "$@"
  fi
}
if [ -n "$RUNAS" ]; then chown "$RUNAS" "$DRILL"; fi

SRC="$DRILL/src"; REST="$DRILL/restored_drill"; WAL="$DRILL/wal"; PITR="$DRILL/pitr"
mkdir -p "$SRC" "$WAL" "$PITR"
[ -n "$RUNAS" ] && chown -R "$RUNAS" "$SRC" "$WAL" "$PITR" "$DRILL"

# --- teardown -------------------------------------------------------------
SRC_PID=""
REST_PID=""
FAIL=0
START_TS="$(date +%s)"
teardown() {
  set +e
  if [ -n "$SRC_PID" ]; then asuser "$PG_CTL" -D "$SRC" -m fast stop >/dev/null 2>&1; fi
  if [ -n "$REST_PID" ]; then asuser "$PG_CTL" -D "$REST" -m fast stop >/dev/null 2>&1; fi
  # kill any stray
  pkill -f "postgres.*-D $SRC" 2>/dev/null || true
  pkill -f "postgres.*-D $REST" 2>/dev/null || true
  if [ "${FB_PITR_DRILL_KEEP:-0}" = "1" ]; then
    echo "pitr-drill: KEEP=1, drill dir retained: $DRILL"
  else
    rm -rf "$DRILL"
  fi
}
trap teardown EXIT INT TERM

# --- initdb scratch cluster ----------------------------------------------
asuser "$INITDB" -D "$SRC" -U francobase_drill --auth=trust >/dev/null 2>&1
# configure
cat >> "$SRC/postgresql.conf" <<EOF
listen_addresses = '127.0.0.1'
port = $PORT
unix_socket_directories = '$DRILL'
wal_level = replica
archive_mode = on
archive_command = 'FB_WAL_ARCHIVE_DIR="$WAL" sh "$BIN/pitr-archive-wal.sh" %p %f'
archive_timeout = 5
max_wal_senders = 3
EOF
chown -R "${RUNAS:-$(id -un)}" "$SRC" 2>/dev/null || true
[ -n "$RUNAS" ] && chown -R "$RUNAS" "$SRC"

asuser "$PG_CTL" -D "$SRC" -l "$DRILL/src.log" -o "-p $PORT" start >/dev/null 2>&1
SRC_PID="1"
# wait ready
i=0
while [ $i -lt 30 ]; do
  if asuser "$PSQL" -h "$DRILL" -p "$PORT" -U francobase_drill -d postgres -c 'select 1' >/dev/null 2>&1; then break; fi
  i=$((i+1)); sleep 1
done

DATABASE_URL="postgres://francobase_drill@/postgres?host=$DRILL&port=$PORT"
# create db? use postgres
asuser "$PSQL" -h "$DRILL" -p "$PORT" -U francobase_drill -d postgres -c "CREATE TABLE IF NOT EXISTS drill_markers(id text, note text);" >/dev/null
asuser "$PSQL" -h "$DRILL" -p "$PORT" -U francobase_drill -d postgres -c "INSERT INTO drill_markers VALUES ('before-backup','m');" >/dev/null

# base backup
asuser env FB_PITR_DIR="$PITR" FB_PITR_KEEP=3 DATABASE_URL="$DATABASE_URL" PATH="$PG_BIN:$PATH" sh "$BIN/pitr-base-backup.sh"

asuser "$PSQL" -h "$DRILL" -p "$PORT" -U francobase_drill -d postgres -c "INSERT INTO drill_markers VALUES ('after-backup-keep','m');" >/dev/null
# target must sit strictly between the keep and drop commits at second
# granularity: sleep before AND after stamping it
sleep 2
TARGET="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
sleep 2
asuser "$PSQL" -h "$DRILL" -p "$PORT" -U francobase_drill -d postgres -c "INSERT INTO drill_markers VALUES ('after-target-drop','m');" >/dev/null
# force WAL switch
asuser "$PSQL" -h "$DRILL" -p "$PORT" -U francobase_drill -d postgres -c "SELECT pg_switch_wal();" >/dev/null 2>&1 || asuser "$PSQL" -h "$DRILL" -p "$PORT" -U francobase_drill -d postgres -c "SELECT pg_switch_xlog();" >/dev/null 2>&1 || true

# wait for archive segments past target (bounded 60s)
deadline=$(( $(date +%s) + 60 ))
while [ "$(date +%s)" -lt "$deadline" ]; do
  if FB_PITR_DIR="$PITR" FB_WAL_ARCHIVE_DIR="$WAL" sh "$BIN/pitr-status.sh" >/dev/null 2>&1; then break; fi
  sleep 1
done
FB_PITR_DIR="$PITR" FB_WAL_ARCHIVE_DIR="$WAL" sh "$BIN/pitr-status.sh" || { echo "pitr-drill: status failed; last archive log lines:" >&2; tail -n 20 "$DRILL/src.log" >&2 2>/dev/null || true; exit 1; }

# stop scratch
asuser "$PG_CTL" -D "$SRC" -m fast stop >/dev/null 2>&1
SRC_PID=""

# restore
asuser env FB_PITR_DIR="$PITR" FB_WAL_ARCHIVE_DIR="$WAL" sh "$BIN/pitr-restore.sh" "$TARGET" "$REST"
[ -n "$RUNAS" ] && chown -R "$RUNAS" "$REST"

# start restored on another port
PORT2=$((PORT + 1))
# ensure not 5432
[ "$PORT2" -eq 5432 ] && PORT2=55001
# update port in restored config? postgresql.auto.conf has no port. pass via -o
asuser "$PG_CTL" -D "$REST" -l "$DRILL/restored.log" -o "-p $PORT2 -c unix_socket_directories=$DRILL" start >/dev/null 2>&1
REST_PID="1"
i=0
while [ $i -lt 60 ]; do
  if asuser "$PSQL" -h "$DRILL" -p "$PORT2" -U francobase_drill -d postgres -c 'select 1' >/dev/null 2>&1; then break; fi
  i=$((i+1)); sleep 1
done

# verify markers
before="$(asuser "$PSQL" -h "$DRILL" -p "$PORT2" -U francobase_drill -d postgres -tAc "SELECT count(*) FROM drill_markers WHERE id='before-backup';" 2>/dev/null || echo 0)"; before="$(printf %s "$before" | tr -d " \n")"
keep="$(asuser "$PSQL" -h "$DRILL" -p "$PORT2" -U francobase_drill -d postgres -tAc "SELECT count(*) FROM drill_markers WHERE id='after-backup-keep';" 2>/dev/null || echo 0)"
drop="$(asuser "$PSQL" -h "$DRILL" -p "$PORT2" -U francobase_drill -d postgres -tAc "SELECT count(*) FROM drill_markers WHERE id='after-target-drop';" 2>/dev/null || echo 0)"

ok=1
[ "$before" -ge 1 ] || { echo "pitr-drill: FAIL marker 'before-backup' absent"; ok=0; }
[ "$keep" -ge 1 ] || { echo "pitr-drill: FAIL marker 'after-backup-keep' absent"; ok=0; }
[ "$drop" -eq 0 ] || { echo "pitr-drill: FAIL marker 'after-target-drop' present (promoted past target)"; ok=0; }

# stop restored
asuser "$PG_CTL" -D "$REST" -m fast stop >/dev/null 2>&1
REST_PID=""

END_TS="$(date +%s)"
ELAPSED=$((END_TS - START_TS))
if [ "$ok" -eq 1 ]; then
  echo "pitr-drill: PASS in ${ELAPSED}s (before-backup present, after-backup-keep present, after-target-drop absent)"
  exit 0
else
  echo "pitr-drill: FAIL"
  exit 1
fi
