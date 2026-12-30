#!/bin/sh
# Tests for the PITR add-on. No real Postgres: pg_basebackup is faked with
# a tarball shaped like the real thing. Run: sh tests/test-pitr.sh
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT INT TERM
pass=0; fail=0
ok()   { pass=$((pass+1)); echo "ok - $1"; }
bad()  { fail=$((fail+1)); echo "FAIL - $1"; }
check() { if [ "$2" -eq 0 ]; then ok "$1"; else bad "$1"; fi; }

# --- fake pg_basebackup: writes base.tar.gz (PG_VERSION), pg_wal.tar.gz
#     and a SIBLING backup_manifest into --pgdata, like real --format=tar.
mkdir -p "$T/fakebin" "$T/src/pg_wal"
echo 16 > "$T/src/PG_VERSION"
echo manifest > "$T/src/backup_manifest"
echo waldata > "$T/src/pg_wal/000000010000000000000001"
cat > "$T/fakebin/pg_basebackup" <<'EOF'
#!/bin/sh
for a in "$@"; do case "$a" in --pgdata=*) D="${a#--pgdata=}";; esac; done
[ -n "${FAKE_PGBB_FAIL:-}" ] && { echo "fake pg_basebackup failure" >&2; exit 1; }
tar -czf "$D/base.tar.gz" -C "$FAKE_SRC" PG_VERSION
cp "$FAKE_SRC/backup_manifest" "$D/backup_manifest"
tar -czf "$D/pg_wal.tar.gz" -C "$FAKE_SRC/pg_wal" 000000010000000000000001
EOF
chmod +x "$T/fakebin/pg_basebackup"
export FAKE_SRC="$T/src"
export PATH="$T/fakebin:$PATH"
export FB_PITR_DIR="$T/pitr" FB_WAL_ARCHIVE_DIR="$T/pitr/wal"
export DATABASE_URL="postgres://unused-in-tests"

# 1. base backup happy path + latest symlink + sidecars
sh "$ROOT/bin/pitr-base-backup.sh" >/dev/null 2>&1; check "base backup succeeds" $?
[ -e "$FB_PITR_DIR/latest/base.tar.gz.sha256" ]; check "latest + sha256 sidecar" $?

# 2. failed pg_basebackup leaves latest untouched, no partial base kept
before="$(readlink "$FB_PITR_DIR/latest")"
FAKE_PGBB_FAIL=1 sh "$ROOT/bin/pitr-base-backup.sh" >/dev/null 2>&1
[ $? -ne 0 ]; check "failed base backup exits non-zero" $?
[ "$(readlink "$FB_PITR_DIR/latest")" = "$before" ]; check "latest untouched after failure" $?
ls "$FB_PITR_DIR" | grep -q '^\.tmp\.' && bad "no partial tmp left" || ok "no partial tmp left"

# 3. WAL archiving: good, idempotent retry, conflict refusal, bad names
mkdir -p "$T/incoming"
printf 'segment-two' > "$T/incoming/000000010000000000000002"
sh "$ROOT/bin/pitr-archive-wal.sh" "$T/incoming/000000010000000000000002" 000000010000000000000002; check "archive WAL segment" $?
sh "$ROOT/bin/pitr-archive-wal.sh" "$T/incoming/000000010000000000000002" 000000010000000000000002; check "identical re-archive is success" $?
printf 'tampered!' > "$T/incoming/evil"
sh "$ROOT/bin/pitr-archive-wal.sh" "$T/incoming/evil" 000000010000000000000002 >/dev/null 2>&1
[ $? -ne 0 ]; check "conflicting segment refused (no overwrite)" $?
[ "$(cat "$FB_WAL_ARCHIVE_DIR/000000010000000000000002")" = "segment-two" ]; check "original segment intact" $?
sh "$ROOT/bin/pitr-archive-wal.sh" "$T/incoming/evil" ../0000000100000000000003 >/dev/null 2>&1
[ $? -ne 0 ]; check "path-traversal WAL name refused" $?
sh "$ROOT/bin/pitr-archive-wal.sh" "$T/incoming/evil" nothex >/dev/null 2>&1
[ $? -ne 0 ]; check "non-hex WAL name refused" $?
: > "$T/incoming/empty"
sh "$ROOT/bin/pitr-archive-wal.sh" "$T/incoming/empty" 000000010000000000000003 >/dev/null 2>&1
[ $? -ne 0 ]; check "empty WAL source refused" $?

# 4. status: contiguous OK, then gap detected
printf 'seg1' > "$FB_WAL_ARCHIVE_DIR/000000010000000000000001"
sh "$ROOT/bin/pitr-status.sh" >/dev/null 2>&1; check "status OK when contiguous" $?
printf 'seg4' > "$FB_WAL_ARCHIVE_DIR/000000010000000000000004"
out="$(sh "$ROOT/bin/pitr-status.sh" 2>&1)"; [ $? -ne 0 ]; check "status FAILS on WAL gap" $?
printf '%s' "$out" | grep -q '1 missing'; check "gap size reported" $?
rm "$FB_WAL_ARCHIVE_DIR/000000010000000000000004"
printf 'seg3' > "$FB_WAL_ARCHIVE_DIR/000000010000000000000003"

# 5. restore guards
sh "$ROOT/bin/pitr-restore.sh" 2026-12-30T06:30:00 "$T/drill1" >/dev/null 2>&1
[ $? -ne 0 ]; check "naive target time refused" $?
sh "$ROOT/bin/pitr-restore.sh" 2026-12-30T06:30:00Z "$T/production" >/dev/null 2>&1
[ $? -ne 0 ]; check "non-drill dest refused" $?
mkdir -p "$T/drill-full"; echo x > "$T/drill-full/existing"
sh "$ROOT/bin/pitr-restore.sh" 2026-12-30T06:30:00Z "$T/drill-full" >/dev/null 2>&1
[ $? -ne 0 ]; check "non-empty dest refused" $?
FB_WAL_ARCHIVE_DIR="$T/empty-wal" sh "$ROOT/bin/pitr-restore.sh" 2026-12-30T06:30:00Z "$T/drill2" >/dev/null 2>&1
[ $? -ne 0 ]; check "missing WAL archive refused" $?

# 6. restore happy path: config, signal, extracted base, perms
sh "$ROOT/bin/pitr-restore.sh" 2026-12-30T06:30:00Z "$T/drill-ok" >/dev/null 2>&1; check "restore stages drill dest" $?
[ -f "$T/drill-ok/PG_VERSION" ] && [ -f "$T/drill-ok/recovery.signal" ]; check "base extracted + recovery.signal" $?
# PG rejects trailing Z in recovery_target_time — config must carry +00:00
grep -q "recovery_target_time = '2026-12-30T06:30:00+00:00'" "$T/drill-ok/postgresql.auto.conf"; check "target time in config (Z normalized)" $?
grep -q "restore_command = 'cp $FB_WAL_ARCHIVE_DIR/%f %p'" "$T/drill-ok/postgresql.auto.conf"; check "restore_command in config" $?
grep -q '|| true' "$T/drill-ok/postgresql.auto.conf" && bad "restore_command must fail on missing WAL" || ok "restore_command fails on missing WAL"
[ "$(stat -c %a "$T/drill-ok")" = "700" ]; check "dest mode 700" $?

# 7. tampered base refused before extraction
base="$(readlink "$FB_PITR_DIR/latest")"
printf 'x' >> "$base/base.tar.gz"
sh "$ROOT/bin/pitr-restore.sh" 2026-12-30T06:30:00Z "$T/drill-tampered" >/dev/null 2>&1
[ $? -ne 0 ]; check "tampered base (sha mismatch) refused" $?
[ ! -e "$T/drill-tampered/PG_VERSION" ]; check "nothing extracted from tampered base" $?

echo "---"
echo "$pass passed, $fail failed"
[ "$fail" -eq 0 ]
