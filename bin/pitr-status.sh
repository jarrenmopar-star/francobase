#!/bin/sh
# FrancoBase PITR — is the recoverable window real, or a hope?
#
#   sh bin/pitr-status.sh
#
# Reports latest base age, WAL segment count/span, and — the part that
# matters — GAPS in the WAL sequence. One missing segment ends replay at
# that point no matter how many later segments exist, so a gap is a
# failing check (exit 1), not a footnote. Segment names are
# TTTTTTTTLLLLLLLLSSSSSSSS (timeline, log, segment, all hex); segments
# roll into the next log after 256 (16MB default segment size — if you
# changed wal_segment_size this gap math needs the same change).
set -eu
DIR="${FB_PITR_DIR:-$(cd "$(dirname "$0")/.." && pwd)/pitr}"
WAL="${FB_WAL_ARCHIVE_DIR:-$DIR/wal}"
fail=0

if [ -e "$DIR/latest" ]; then
  echo "base: $(readlink "$DIR/latest" 2>/dev/null || echo "$DIR/latest")"
  [ -f "$DIR/latest/meta.env" ] && grep '^created_utc=' "$DIR/latest/meta.env" | sed 's/^/base /'
else
  echo "base: NONE — run pitr-base-backup.sh"; fail=1
fi

[ -d "$WAL" ] || { echo "wal: archive $WAL missing"; exit 1; }
# Full segments only (24 hex, no suffix), sorted; .history/.backup/.partial
# are real archive citizens but not part of the segment sequence.
segs="$(ls "$WAL" | grep -E '^[0-9A-Fa-f]{24}$' | sort || true)"
count="$(printf '%s\n' "$segs" | grep -c . || true)"
echo "wal: $count full segments in $WAL"
[ "$count" -gt 0 ] || { echo "wal: EMPTY — archive_command is not landing segments"; exit 1; }
echo "wal: first $(printf '%s\n' "$segs" | head -n1)  last $(printf '%s\n' "$segs" | tail -n1)"

gaps="$(printf '%s\n' "$segs" | awk '
  function hex2dec(h,   n,i,c) { n=0; for(i=1;i<=length(h);i++){ c=index("0123456789ABCDEF", toupper(substr(h,i,1)))-1; n=n*16+c } return n }
  {
    tl=substr($0,1,8); seq=hex2dec(substr($0,9,8))*256 + hex2dec(substr($0,17,8))
    if (tl==ptl && seq!=pseq+1) printf "gap after %s: next is %s (%d missing)\n", prev, $0, seq-pseq-1
    ptl=tl; pseq=seq; prev=$0
  }')"
if [ -n "$gaps" ]; then
  printf '%s\n' "$gaps"
  echo "wal: GAPS FOUND — replay stops at the first gap; take a fresh base backup now"
  fail=1
else
  echo "wal: sequence contiguous (per timeline)"
fi
[ "$fail" -eq 0 ] && echo "pitr-status: OK" || echo "pitr-status: FAIL"
exit "$fail"
