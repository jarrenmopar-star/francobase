# Changelog

## Unreleased
- Doctor gate: `node bin/doctor.mjs [migrations-dir]` runs preflight + RLS audit + migration audit as one pre-deploy verdict — SQL files are loaded once and the identical set feeds both audits (they cannot disagree about which migrations were checked), `./sql` is auto-detected when no paths are given, and a skipped check is listed loudly with its reason instead of silently counting as a pass (`--require-all` turns a skip into a failure for CI). Fail-closed aggregation: a check that throws is an error (exit 2, exception text never copied into the report), `ok:true` carrying fail problems still fails, and summaries never under-report capped problem lists; problem text is capped and control characters stripped so a hostile filename cannot forge report lines. `--file`/`--production`/`--schema`/`--force`/`--strict`/`--json`, exit 0/1/2 like the standalone CLIs, which are unchanged. Docs in `docs/DOCTOR.md`, tests in `gateway/lib/doctor.test.js` (11).
- Migration safety audit: `node bin/migration-audit.mjs <migrations-dir>` statically audits migration SQL before it runs — DROP TABLE/COLUMN/SCHEMA, TRUNCATE, unbounded DELETE/UPDATE (including `WHERE true`; a subquery WHERE does not bound the outer statement), and ADD COLUMN NOT NULL without a default fail with file:line; non-concurrent index builds/drops, constraints added without NOT VALID, ALTER COLUMN TYPE, SET NOT NULL, renames, VACUUM FULL, and non-concurrent REINDEX warn. Tables plainly created earlier in the same audited set are known-new and exempt (CREATE TABLE IF NOT EXISTS is not — it may pre-exist with data); comments/strings/dollar-quoted bodies are masked via the RLS auditor's lexer and an unterminated literal fails closed. A finding can be waived per statement only with a stated reason (`-- migration-audit: allow <rule> <reason>` directly above it); reasonless, unknown-rule, or misplaced waivers warn and waive nothing, and waived findings are counted and listed. `--strict`/`--json`, exit 0/1/2 like preflight. Docs in `docs/MIGRATION-AUDIT.md`, tests in `gateway/lib/migration-audit.test.js` (10).
- RLS policy audit: `node bin/rls-audit.mjs <migrations-dir>` statically audits migration SQL before it runs — public-schema tables without `ENABLE ROW LEVEL SECURITY`, permissive `USING (true)`/`WITH CHECK (true)` policies, and the implicit-true Postgres defaults (a policy with no `USING` clause, an `INSERT` policy with no `WITH CHECK`) fail with file:line; anon/PUBLIC write policies and grants, views without `security_invoker`, materialized views, and `SECURITY DEFINER` functions without a pinned non-public `search_path` warn. Comments, string literals, and dollar-quoted bodies are masked so DDL-looking text inside them never counts; an unterminated literal fails closed. State tracks across files in apply order (renames/drops included); `--schema`, `--force`, `--strict`, `--json`, exit 0/1/2 like preflight. Docs in `docs/RLS-AUDIT.md`, tests in `gateway/lib/rls-audit.test.js` (22). The live `/admin/doctor` RLS report is unchanged — this catches the same gaps pre-deploy.

## v1.8.0 — 2026-12-30 (backup integrity + PITR + storage CORS/routing)
- PITR drill CI: `.github/workflows/pitr-drill.yml` runs the PITR guard suites (`tests/test-pitr.sh`, `tests/test-pitr-drill.sh`) and the live end-to-end drill (`bin/pitr-drill.sh` against a real Postgres installed on the runner) on PITR-path pushes/PRs, weekly (Mon 14:37 UTC), and on demand — read-only permissions, and CI fails unless the drill log contains its PASS line, so an exit-0 without a verified restore cannot pass. Main CI now runs the full unit suite by glob (`gateway/lib/*.test.js`) instead of an enumerated subset that silently skipped 5 of 9 test files; `gateway/lib/pitr-ci.test.js` contract-tests both workflows so neither gate can be quietly removed. First CI drill run caught a real clone bug: `bin/*.sh` ship without the exec bit in git, so the drill's `archive_command` (and the docs example) now invoke `pitr-archive-wal.sh` via `sh`, and a status failure prints the archive log tail instead of a bare message.
- Live PITR drill: `bin/pitr-drill.sh` runs a full chain against a real local Postgres (scratch cluster, base backup, WAL archive, PITR restore, marker verification) — PASS in 9s on Postgres 17, 2026-12-30. First live run caught two bugs fake-based tests missed: `backup_manifest` is a sibling of `base.tar.gz`, not inside it (base-backup now checks + checksums the sibling, restore verifies it), and Postgres rejects trailing `Z` in `recovery_target_time` (restore normalizes to `+00:00`). Guard matrix in `tests/test-pitr-drill.sh` (10 checks), PITR suite now shipped in `tests/test-pitr.sh` (27 checks, fake shape corrected to match real pg_basebackup).
- PITR/WAL add-on (self-host): `bin/pitr-base-backup.sh` (verified base backup + SHA-256 sidecars), `bin/pitr-archive-wal.sh` (fsync WAL archive_command helper, refuses overwrite-with-different-contents), `bin/pitr-restore.sh` (timezone-required guarded point-in-time restore; drill-named destinations unless explicitly allowed; never starts Postgres), `bin/pitr-status.sh` (WAL gap check). Docs in `docs/PITR.md`.
- Backup integrity verification: `GET /admin/backup/verify` (service_role) checks the PGDMP archive header, full SHA-256 against a sidecar, counts-manifest validity/pairing, and the `pg_restore` table of contents — a zero-byte, plain-SQL, tampered, or mismatched-manifest dump can no longer report "fresh". `/admin/backup/status` and `/admin/doctor` now surface `corrupt`/`degraded` with named problems. New `bin/backup.sh` (verified pg_dump + SHA-256 sidecar + per-table counts manifest, atomic `latest.*` promotion, retention) and `bin/restore-drill.sh` (integrity checks + optional scratch-database restore that refuses non-drill database names). Guarded by backup tests in `gateway/lib/utility.test.js`.
- Storage CORS allowlist closed: direct object downloads (public, signed, legacy) hardcoded `Access-Control-Allow-Origin: *` even with `FB_CORS_ORIGINS` set, and image render / TUS resumable / S3 sent no CORS headers at all. All storage surfaces now share the exact-origin allowlist, expose `Location`/`Upload-Offset`/`ETag` for browser TUS/S3 clients, cap preflight cache at 600s, and send `Vary: Origin` on every allowlist-configured response (including denied ones, so shared caches cannot replay one origin's headers to another). Guarded by `gateway/lib/storage-cors.test.js`.
- Storage-plus routing fix: image render (`/storage/v1/render/image/*`), TUS resumable uploads (`/storage/v1/upload/resumable`) and S3 SigV4 (`/storage/v1/s3`) were shadowed by the generic `/storage` dispatch and 404'd through the gateway despite shipping in v1.4. They now dispatch first, guarded by `gateway/lib/route-order.test.js`. TUS uploads are also owner-bound: HEAD/PATCH/DELETE by a different user return 404.
- Version-drift guard in the unit suite: `gateway/lib/version.test.js` asserts every version pin (config, installer, server fallback, MCP serverInfo x2, agent.json, SECURITY.md, CHANGELOG heading, README) equals package.json, so a release bump cannot silently miss a spot; `discovery.test.js` now derives the expected version instead of hardcoding it.

## v1.7.0 — 2026-12-23 (utility pack)
- `GET /utility/capabilities` — public feature/provider discovery (booleans only, no secrets).
- `GET /utility/openapi.json` — OpenAPI 3.1 for FrancoBase-specific routes.
- `GET /admin/doctor` (service_role) — DB/extensions, per-table RLS/policy gaps, auth/storage counts, queue backlogs, migrations, backup freshness, actionable warnings.
- `GET /admin/backup/status` (service_role) — local backup age/size/manifest; honest `missing` on hosted.
- `POST /admin/csv/export` / `POST /admin/csv/import` (service_role) — any public table; dry-run, upsert, atomic single-statement import, spreadsheet-formula-safe export.
- `POST /vectors/delete` (service_role) — bulk delete by id or source_table + record_ids.
- Dashboard Utility tab (capabilities, doctor, CSV export/import).
- CORS allowlist via `FB_CORS_ORIGINS` (exact origins; permissive when unset).
- Private storage bucket metadata is owner/service_role only (audit fix).
- Health-probe cache/coalescing (2s) in every copy — Dec 23 k6 scale proof: 413→766 req/s, p95 1012→31ms.
- Tests: 31/31 (JWT + hardening + utility). CI runs all three suites.

## v1.6.1 — 2026-12-20 (security hardening)
GraphQL parser hang fix, passkey CBOR bounds, AI SSRF guard, installer
shell-interpolation + secrets-permission fixes, regression tests, boot-smoke CI.

## v1.6.0 — 2026-12-15
Database-branching proxy + phone OTP code (provider credentials activate).

## v1.5.0 — 2026-12-15
Dashboard Functions/GraphQL/AI tabs, `npx francobase` installer, app templates,
`/admin/cost`, passkeys.

## v1.4.0 — 2026-12-15
Edge Functions, GraphQL, storage image transforms + TUS + S3 protocol.

## v1.3.0 — 2026-12-15
AI-native layer: RAG chat (BYOK), MCP endpoint, auto-embed triggers.

## v1.2.0 / v1.1.0 — 2026-12-15
GitHub OAuth live; Google OAuth live (Discord code-ready).

## v1.0.0 — 2026-12-15
Open-source MIT release: Postgres + PostgREST, auth, storage, realtime, vectors.
