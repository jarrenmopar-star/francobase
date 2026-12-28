# Contributing to FrancoBase

Thanks for looking. FrancoBase is a lean, self-hosted Supabase-style backend
(Postgres + PostgREST + auth + storage + realtime + GraphQL + edge functions
+ pgvector + MCP) built to run for $0 on free tiers or any small box.

## Ground rules

- **Honesty over hype.** Docs and listings state real limits (see
  [VERDICT.md](VERDICT.md), an independent audit we publish unedited in
  score). Don't add claims the code can't back up.
- **No secrets in the repo.** Configuration comes from environment variables;
  `.env.example` documents every variable with placeholder values only.
- **Tests prove it.** New behavior ships with a test. The suite runs in CI:
  `node gateway/lib/jwt.test.js`, `node gateway/lib/hardening.test.js`,
  `node gateway/lib/utility.test.js`.
- **Keep the copies in sync.** The gateway ships in `gateway/`; if you change
  a library file, the same change belongs in every deployment copy of this
  project. Version bumps update `package.json`, `config.json`, the installer
  pin in `bin/francobase.mjs`, the server fallback version, and this README —
  CI enforces the match.

## Reporting bugs

Open an issue with: what you ran (Docker Compose / Render + Neon / `npx`),
the exact request or command, what you expected, and what happened
(status code + response body, secrets redacted).

## Security issues

See [SECURITY.md](SECURITY.md) — please don't open public issues for
vulnerabilities.

## License

MIT. By contributing you agree your contribution is licensed under MIT.
