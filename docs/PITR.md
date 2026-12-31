# FrancoBase PITR add-on — point-in-time recovery

Logical dumps (`bin/backup.sh` in FrancoBase) restore you to *when the
dump ran*. PITR restores you to *any moment since the base backup* — the
minute before the bad migration, the accidental `DELETE`, the deploy that
corrupted a table. This add-on is the WAL half of FrancoBase's backup
story (VERDICT item 3): verified base backups + continuous WAL archiving
+ a guarded restore + a gap checker.

**Self-host only.** PITR needs WAL access. Hosted Postgres that does not
expose WAL archiving (including FrancoBase's own hosted demo) cannot do
this, and these scripts fail loudly there instead of pretending.

## Setup (once)

In `postgresql.conf` on your FrancoBase Postgres, then restart:

```
wal_level = replica
archive_mode = on
archive_command = 'FB_WAL_ARCHIVE_DIR=/var/backups/francobase/wal sh /path/to/bin/pitr-archive-wal.sh %p %f'
archive_timeout = 60
max_wal_senders = 3
```

`archive_timeout` bounds your recovery-point objective: with 60, you can
lose at most ~60 seconds of transactions in a total-loss disaster. The
base-backup role needs `REPLICATION`.

## Daily / continuous

```
DATABASE_URL=postgres://... FB_PITR_DIR=/var/backups/francobase sh bin/pitr-base-backup.sh   # daily cron
FB_PITR_DIR=/var/backups/francobase FB_WAL_ARCHIVE_DIR=/var/backups/francobase/wal sh bin/pitr-status.sh  # daily check, exit 1 on gaps
```

`pitr-archive-wal.sh` runs from `archive_command`: fsync'd copy, verified
against the source, atomic rename, and a hard refusal to overwrite an
existing segment with different contents. Exit 0 means durably archived —
Postgres may recycle the original on that word, so the script never says
it early.

## Live drill (one command)

```
sh bin/pitr-drill.sh
```

Self-contained: scratch cluster on a high port, base backup, WAL archive, PITR restore, marker verification. Needs local Postgres binaries; proves the chain on this box, not your prod config.

CI proves it continuously: `.github/workflows/pitr-drill.yml` installs Postgres on the runner and runs both guard suites plus this live drill on PITR-path pushes/PRs, weekly, and on demand, failing unless the drill prints its PASS line.

## Restore (disaster when needed)

```
FB_PITR_DIR=/var/backups/francobase FB_WAL_ARCHIVE_DIR=/var/backups/francobase/wal \
  sh bin/pitr-restore.sh 2026-12-30T06:30:00Z /srv/francobase_drill
postgres -D /srv/francobase_drill -p 55432   # you start it, on a safe port
```

Guards: target time must carry a timezone; destination must be empty and
named `*drill*`/`*test*`/`*scratch*` unless `FB_PITR_ALLOW_PROD=1`; base
SHA-256 sidecars verified before extraction; escaping tar entries
refused; empty WAL archive refused (no base-only restore dressed as
PITR). The script stages recovery and stops — it never starts Postgres
for you.

## Retention rule (the one that bites)

Never delete WAL newer than your **oldest retained base backup**. A base
without its WAL chain is a photograph; WAL without a base is film with no
first frame. `pitr-base-backup.sh` prunes bases only and never touches
WAL. Prune WAL manually (or by age ≥ oldest base age + margin) and run
`pitr-status.sh` after: one missing segment ends replay at that point,
however many later segments exist.

## Honest limits

- Gap math assumes the default 16MB `wal_segment_size` (256 segments per
  log). Changed it? The status check needs the same change.
- Base backups are full `pg_basebackup` tarballs — no incremental, no
  compression beyond gzip, no object-storage shipping. Copy
  `$FB_PITR_DIR` off-box yourself; a backup on the dying disk is a hope.
- No encryption at rest beyond filesystem permissions (umask 077, dest
  700). Encrypt the backup volume if the data warrants it.
- Recovery target is time-based only (no named restore points / XID).
- Live drill proven 2026-12-30 against real Postgres 17: `sh bin/pitr-drill.sh`
  PASS in 9s (base backup, WAL archive, restore to target, marker
  verification). Needs local PG binaries; scratch cluster only; proves the
  chain on this box, not your prod config. The first live run caught two
  real bugs the fake-based tests could not: `backup_manifest` is a sibling
  of `base.tar.gz` (not inside it), and Postgres rejects a trailing `Z` in
  `recovery_target_time` (restore now normalizes to `+00:00`).

## Tests

```
sh tests/test-pitr.sh        # 27 checks, no Postgres required
sh tests/test-pitr-drill.sh  # guard matrix, no Postgres required
npm test                     # gateway suite
```
