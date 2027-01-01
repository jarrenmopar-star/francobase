# Preflight config check

Run this before first boot. It checks your `.env` for the mistakes that
otherwise surface in production: placeholder secrets copied from
`.env.example`, short or reused passwords, permissive CORS, and a demo
session left enabled.

**Secret-safety guarantee:** the checker never prints env values — not in
the report, not in `--json` output, not in error messages. Problems name
the variable (and, for malformed lines, the line number) only, so the
output is safe to paste into an issue or chat.

## Usage

```sh
node bin/preflight.mjs                  # checks ./.env if present
node bin/preflight.mjs --production     # stricter rules for a live deploy
node bin/preflight.mjs --file /path/to/.env --json
node bin/preflight.mjs --strict         # warnings also fail the run
```

If there is no `./.env`, the current process environment is checked and a
`no-env-file` warning says so.

Exit codes: `0` pass, `1` fail (or any warning with `--strict`),
`2` usage or file error. That makes it usable as a CI or deploy gate:

```sh
node bin/preflight.mjs --production --strict || exit 1
```

## What it checks

- **Required secrets** — `FB_JWT_SECRET`, `FB_PG_SUPER_PASSWORD`,
  `FB_APP_DB_PASSWORD`, `FB_REPL_PASSWORD`, `FB_AUTHENTICATOR_PASSWORD`:
  present, not a placeholder, at least 32 characters, not reused across
  variables, and not obviously non-random. Passwords must be URL-safe
  (`A-Za-z0-9-_`) because they travel inside connection URLs.
- **CORS** — `FB_CORS_ORIGINS` unset or `*` warns in development and
  fails with `--production`. Every entry must be an exact origin like
  `https://app.example.com` (no path, query, credentials, or wildcards);
  invalid entries are reported by position, never echoed. Plain `http://`
  for a non-localhost host warns.
- **Demo mode** — `FB_DEMO` should be `0` or `1`; in production anything
  other than `0` warns.
- **Optional values** — a placeholder-looking `GEMINI_API_KEY`, an
  out-of-range `PORT`, and a malformed `DATABASE_URL` (including
  `sslmode=disable` in production) are flagged without echoing them.
- **File syntax** — malformed `.env` lines and invalid variable names
  fail with their line number; duplicate keys warn (last value wins).

## Fixing common failures

- `placeholder` / `too-short` / `low-variety`: generate a fresh random
  value per variable, 32+ characters, URL-safe for passwords.
- `reused-secret`: each variable gets its own value — one leaked secret
  must not unlock the others.
- `cors-unset` / `cors-wildcard`: set `FB_CORS_ORIGINS` to the exact
  origins of your frontends, comma-separated.
- `demo-enabled`: set `FB_DEMO=0` on any production deploy.
