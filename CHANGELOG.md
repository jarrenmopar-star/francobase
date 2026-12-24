# Changelog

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
