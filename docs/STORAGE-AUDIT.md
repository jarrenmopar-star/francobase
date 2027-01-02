# FrancoBase storage audit — bucket policy, checked before deploy

`node bin/storage-audit.mjs buckets.json` statically audits a storage
bucket export — the `storage.buckets` rows (migration 014) as returned
by `GET /storage/v1/bucket`: `id`, `name`, `public`, `file_size_limit`,
`allowed_mime_types`, `owner`. A JSON array, or `{"buckets": [...]}`
wrapping one. No database needed; owner ids are never printed.

Bucket rows are the whole storage security policy, and the seeded
defaults are sharp: the seeded `public` bucket has no size limit and
no mime allowlist. Public objects are served with **no auth** at
`/storage/v1/object/public/:bucket/*path`, inline, with the stored
mime type as `Content-Type` and no CSP/`nosniff`/disposition guard.
Upload mime is caller-supplied, so `allowed_mime_types` is the only
gate — a public bucket that allows `text/html` or `image/svg+xml`
(or everything) is stored XSS on the gateway origin for anyone who
can upload.

## What it checks

**Fails**

- Public bucket allowing a scriptable mime type (`text/html`,
  `application/xhtml+xml`, `image/svg+xml`, `text/javascript`,
  `application/javascript`) or `*/*`.
- The seeded `private` bucket made public.
- `public` flag that is not a JSON boolean (`"false"` would coerce to
  public), invalid/reserved (`list`, `sign`, `move`, `copy`,
  `upload`, `admin`, `v1` — route names that shadow objects),
  duplicate, or case-colliding bucket ids.
- `file_size_limit` that is not a positive integer (a non-numeric
  limit compares as NaN at upload and the size check never trips).
- Mime entries that can never match an upload (`png`,
  `image/png; charset=…`, `Image/PNG`, bare `*`) — protection that
  looks present and is not.
- Malformed exports: not a list, non-object rows, more than 1000
  buckets (refuses rather than checking only some).

**Warns** (fail with `--production` where noted)

- Public bucket with no `file_size_limit` (uploads bounded only by
  the 50MB hard cap) or no `allowed_mime_types` — **fail in
  production**.
- Public bucket allowing `text/*` or `image/*` (includes `text/html`
  / `image/svg+xml`); enumerate exact types instead.
- Public bucket whose name reads as non-public (`user-backups`,
  `internal-docs`, …); the seeded `public` bucket made private.
- `file_size_limit` above the 50MB hard cap — silently ineffective,
  the effective limit is 50MB either way.
- `*/*` in a private bucket (a stored-XSS hole the moment it is made
  public), a missing `public` flag (export cannot prove private),
  an empty export (an empty audit is not a pass).

## Usage

```sh
node bin/storage-audit.mjs buckets.json
node bin/storage-audit.mjs --production --strict buckets.json   # CI gate
curl -s -H "apikey: $SERVICE_KEY" https://your-instance/storage/v1/bucket \
  | node bin/storage-audit.mjs --production -
node bin/doctor.mjs --buckets=buckets.json migrations/          # in the doctor verdict
```

Exit codes: `0` pass, `1` fail (or warn with `--strict`), `2`
usage/file error. `--json` for machine-readable output. In
`bin/doctor.mjs` the storage check runs only when `--buckets` is
given (bucket rows live in the database; there is no file to
auto-detect, and existing `--require-all` CI verdicts do not change).

Tests: `gateway/lib/storage-audit.test.js` (12).

Residual: this gates bucket *configuration*. Public objects are
still served without `X-Content-Type-Options: nosniff`, so a
mislabelled upload relies on the browser honouring the stored
Content-Type; adding nosniff (and a sandbox CSP for public objects)
in `serveObject` is the serving-side hardening this audit does not
replace. Re-run the audit after any bucket change — it is a
point-in-time check of the export you feed it.
