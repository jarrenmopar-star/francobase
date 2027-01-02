# Auth config audit — pre-deploy check for auth knobs

`node bin/auth-audit.mjs` statically audits the auth-related environment
before deploy. Several auth settings are dev/test affordances that become
account-takeover holes if they reach production; this catches them while
they are still just lines in a `.env` file. It also runs as the
**auth-audit** check inside `node bin/doctor.mjs`, over the identical env
values preflight sees.

Env values are never printed — findings name variables (and allowlist
entry numbers) only, so output is safe to paste into an issue or chat.

## Usage

```sh
node bin/auth-audit.mjs                       # ./.env, else process env
node bin/auth-audit.mjs --file .env.production --production --strict
node bin/auth-audit.mjs --json
```

Exit codes: `0` pass, `1` fail (or warnings under `--strict`),
`2` usage/file error.

## What it checks

- **`FB_AUTH_DEV_LINKS=1`** echoes magic-link/recovery/confirmation
  `action_link` values in API responses — anyone who can trigger a
  signup/recover/OTP for an address receives its login link. Fails with
  `--production`, warns otherwise. A set-but-not-`1` value (e.g. `true`)
  warns as ineffective: the runtime only honors the exact value `1`.
- **Email confirmation off** (`FB_AUTH_CONFIRM` not `1`) warns: accounts
  can register addresses they do not own.
- **`FB_SITE_URL`** unset warns (it defaults to the hosted relay domain,
  so a self-hoster's auth links point at someone else's site).
  Plaintext `http` on a non-localhost host fails with `--production`;
  userinfo (`user:pass@host`), query strings, and fragments fail always;
  a path component warns because auth routes are appended verbatim.
- **`FB_AUTH_REDIRECT_ALLOWLIST`** entries are matched at runtime with a
  raw string prefix, and OAuth tokens return in the redirect fragment.
  A bare-origin entry with no trailing slash (`https://app.example.com`)
  therefore also matches lookalike hosts
  (`https://app.example.com.evil.com/…`, `https://app.example.com@evil.com/…`)
  and **fails** — add the trailing slash. Wildcards, userinfo, and
  query/fragment entries fail; a mid-path entry (`…/app`) warns because
  sibling paths (`…/app-evil`) also match; plaintext-`http` entries fail
  with `--production`.
- **OAuth providers** (Google/GitHub/Discord): only one of
  `FB_<P>_CLIENT_ID` / `FB_<P>_CLIENT_SECRET` set warns (the provider is
  silently disabled); a placeholder-looking client secret fails, an
  unusually short one warns. Endpoint overrides (`FB_<P>_AUTH_URL`,
  `_TOKEN_URL`, `_TOKENINFO_URL`, `_API_URL`) exist for tests, but the
  token exchange POSTs the auth code and `client_secret` to the token
  URL — an override pointing at a non-provider host fails while the
  provider is enabled (warns while disabled), as does a non-`https`
  override.
- **`FB_RP_ID`** (passkeys) must be a bare domain — no scheme, port, or
  path — and must be the `FB_SITE_URL` host or a parent domain of it;
  browsers reject ceremonies whose RP ID does not suffix-match the
  origin.

## Limits

Static config only: it does not contact providers, verify that a client
ID/secret pair is accepted, or check redirect URIs registered in the
provider consoles. Pair it with preflight (secrets/CORS) via
`bin/doctor.mjs`.
