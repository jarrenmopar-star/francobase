# FrancoBase doctor — one gate, pre- and post-deploy

`node bin/doctor.mjs` runs the four standalone pre-deploy checks and
returns one verdict; `--buckets=PATH` adds the storage bucket audit
and `--surface` adds the live hosted surface, each as an extra check
in the same verdict:

1. **preflight** — `.env` config (required secrets present, random-looking,
   32+ chars, URL-safe, not reused; exact CORS origins; demo mode, PORT,
   `DATABASE_URL`). Env values are never printed, in any mode.
2. **auth-audit** — auth config over the same env values (`FB_AUTH_DEV_LINKS`
   echo, confirmation off, `FB_SITE_URL`, redirect-allowlist prefix safety,
   OAuth credentials/endpoint overrides, passkey `FB_RP_ID`).
3. **rls-audit** — migration SQL for row-level-security gaps (public tables
   without RLS, permissive/implicit-true policies, anon write grants,
   views bypassing RLS, `SECURITY DEFINER` without a pinned `search_path`).
4. **migration-audit** — the same SQL for destructive or lock-heavy
   statements (DROP, TRUNCATE, unbounded DELETE/UPDATE, `NOT NULL`
   without a default, non-concurrent index builds, renames).
5. **storage-audit** (only with `--buckets=PATH`) — a storage bucket
   export (`storage.buckets` rows): public buckets with no size/mime
   limits, scriptable mime types in public buckets (stored XSS on the
   gateway origin), the seeded `private` bucket made public. Opt-in
   like `--surface` (bucket rows live in the database, nothing to
   auto-detect), so existing `--require-all` verdicts do not change.
   Docs: `docs/STORAGE-AUDIT.md`.
6. **surface** (only with `--surface`) — the hosted surface check
   (`bin/surface-check.mjs`): health + version, `agent.json` /
   `.well-known/agent.json` discovery + ETag, `llms.txt`,
   backup-verify gating (401/403 pass, 404 = stale deploy, 200 =
   unauthenticated admin surface), dashboard, and CORS reflection.
   Expected version comes from `package.json`, the same source the
   standalone checker defaults to.

The env is loaded **once** (preflight and auth-audit see identical
values; parse findings are reported once, by preflight). The SQL files
are loaded **once** and the identical set feeds both
audits, so they can never disagree about which migrations were checked.
No database is needed; nothing is executed against Postgres.

## Usage

```sh
node bin/doctor.mjs                      # ./.env (or process env) + ./sql if present
node bin/doctor.mjs migrations/          # explicit SQL paths (files or dirs)
node bin/doctor.mjs --production --strict --require-all migrations/   # CI gate
node bin/doctor.mjs --file .env.production --json migrations/
node bin/doctor.mjs --surface migrations/          # + live hosted surface
node bin/doctor.mjs --surface=https://staging.example.com --json
```

Options: `--file PATH`, `--production`, `--schema a,b` (repeatable,
default `public`), `--force` (warn when RLS is enabled but not FORCEd),
`--surface[=URL]`, `--surface-timeout-ms N` (1–120000, requires
`--surface`), `--require-all`, `--strict`, `--json`, `--help`.

Without `--surface`, doctor makes **no network requests** — the
offline pre-deploy gate is unchanged, and `--require-all` in CI does
not suddenly demand a live instance. `--surface` alone checks the
hosted instance (`https://francobase-render.onrender.com`);
`--surface=URL` checks yours. The URL must be http(s) with no
credentials, query, or fragment (usage error otherwise), and only the
origin/path is ever printed. A surface that cannot be reached is an
`ERROR` (exit 2), never a pass; a reachable-but-wrong surface (stale
deploy, version drift, reflected CORS) is a `FAIL` with each sub-check
named (`surface-agent-json`, `surface-cors-not-reflected`, …).

## Skips, errors, exit codes

- With no SQL paths and no `./sql` directory, the SQL audits are
  **skipped** and listed as `SKIPPED` with the reason — never silently
  counted as passing. `--require-all` turns any skip into a failure, so
  CI can demand every check actually ran.
- A check that cannot run is an `ERROR`; its exception message is never
  copied into the report (it could embed env values).
- Exit codes: `0` pass, `1` fail (or warnings under `--strict`),
  `2` usage/file error or a check that could not run.

The standalone CLIs (`bin/preflight.mjs`, `bin/rls-audit.mjs`,
`bin/auth-audit.mjs`,
`bin/migration-audit.mjs`) are unchanged; doctor is the one-command
front door over the same libraries. This is the pre-deploy companion to
the live `GET /admin/doctor` endpoint, which reports on a running
instance instead.
