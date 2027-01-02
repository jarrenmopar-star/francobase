# FrancoBase doctor — one pre-deploy gate

`node bin/doctor.mjs` runs the four standalone pre-deploy checks and
returns one verdict:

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
```

Options: `--file PATH`, `--production`, `--schema a,b` (repeatable,
default `public`), `--force` (warn when RLS is enabled but not FORCEd),
`--require-all`, `--strict`, `--json`, `--help`.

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
