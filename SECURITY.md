# Security Policy

## Supported versions

Only the latest release (currently v1.7.0) receives security fixes.

## Reporting a vulnerability

Email **jarrenmopar@gmail.com** with "FrancoBase security" in the subject.
Include reproduction steps and impact. Please don't open a public issue for
an unpatched vulnerability.

We aim to acknowledge within a few days. FrancoBase is a small open-source
project maintained by one person — there is no bug bounty.

## Known posture (honest list)

- Row-level security is enforced by Postgres policies; the service-role key
  bypasses RLS by design — treat it like a root password.
- CORS is permissive by default for compatibility; set `FB_CORS_ORIGINS`
  to an exact allowlist for production. Direct storage download responses
  still send a permissive CORS header (known gap).
- Edge Functions run your own code in a Deno subprocess with network access;
  they are not a hostile multi-tenant sandbox.
- There is no point-in-time recovery or read-replica story yet; backups are
  scheduled dumps. See [VERDICT.md](VERDICT.md) for the full gap list.
