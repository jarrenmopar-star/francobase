# FrancoBase

[![CI](https://github.com/jarrenmopar-star/francobase/actions/workflows/ci.yml/badge.svg)](https://github.com/jarrenmopar-star/francobase/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/jarrenmopar-star/francobase)](https://github.com/jarrenmopar-star/francobase/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![npm](https://img.shields.io/npm/v/francobase)](https://www.npmjs.com/package/francobase)
[![Featured on Open Source Alternative](https://opensourcealternative.dev/badges/featured.svg)](https://opensourcealternative.dev)
[![Featured on LaunchIgniter](https://launchigniter.com/api/badge/francobase?theme=dark)](https://launchigniter.com/products/francobase)
[![Glama MCP server](https://glama.ai/mcp/servers/jarrenmopar-star/francobase/badges/score.svg)](https://glama.ai/mcp/servers/jarrenmopar-star/francobase)

**A free, self-hosted Supabase alternative.** PostgreSQL + PostgREST REST API with row-level security, GoTrue-style auth (email/password, magic links, TOTP MFA, Google + GitHub OAuth, passkeys), storage buckets with signed URLs + S3 protocol + TUS resumable uploads + image transforms, realtime WebSockets (broadcast, presence, Postgres changes), Edge Functions, GraphQL, pgvector semantic search with automatic embeddings, and an AI-native layer (MCP server for agents, RAG chat-with-your-data BYOK, auto-embed triggers) — in one Docker container, with a dashboard. No idle-project pausing, no credit card, your data in your Postgres.

[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy)

- **Live demo (read-only, no key):** https://francobase-render.onrender.com/dashboard → "Try Demo"
- **Demo tools:** https://wantprompt.com/francobase-tools.html (semantic notes, live poll, file drop, guestbook, JSON bin — all running on FrancoBase)
- **Landing page:** https://wantprompt.com/francobase.html
- **Independent audit:** [FrancoBase: an honest 4 out of 10](VERDICT.md) — Perplexity Computer tested the live instance, repo, npm package, and docs on Dec 16, 2026; corrections and remaining gaps included.

## Why

Hosted free tiers pause idle projects, demand a card, or shut down. FrancoBase is the lean backend a small app actually needs, self-hosted for $0 on free tiers (Neon Postgres + Render) or on any box with Docker.

## Architecture

```mermaid
flowchart LR
  App[Your app / supabase-js] --> GW[Core gateway :8080<br/>auth · storage · GraphQL<br/>edge functions · MCP · dashboard]
  Agent[AI agent] -->|MCP /ai/mcp| GW
  GW --> PGRST[PostgREST :3000]
  GW --> RT[Realtime :8200<br/>broadcast · presence · PG changes]
  PGRST --> PG[(PostgreSQL 16<br/>RLS · pgvector)]
  RT --> PG
  GW --> PG
```

## Features

- **Auth** — `/auth/v1/*` GoTrue-compatible shapes, so `@supabase/supabase-js` works: signup, anonymous auth, refresh-token rotation with reuse detection, magic links + 6-digit OTP, Google + GitHub OAuth (`signInWithOAuth`; Discord code-ready), passkeys (WebAuthn), password recovery, email confirmation, MFA TOTP, admin user CRUD with bans.
- **REST** — real PostgREST: tables become endpoints with filters, ordering, pagination, embedded joins; RLS decides what each role sees.
- **Storage** — buckets with RLS, upload/download/list/move/copy, public URLs, HMAC signed URLs (≤7 days), signed uploads, S3 protocol (SigV4), TUS resumable uploads, image transforms.
- **Edge Functions + GraphQL** — deploy/invoke JS functions (Deno sandbox, versioning); pg_graphql-style GraphQL endpoint with RLS.
- **AI-native** — MCP exposes health, semantic search, table discovery, and bounded table reads to agents. These tools are read-only and require a service-role JWT or configured `FB_MCP_TOKEN`; the stdio bridge is `node bin/mcp-stdio.mjs` with `FB_MCP_URL` and `FB_MCP_TOKEN` set. RAG chat uses your own provider key, and auto-embedding setup is a separate service-role-only endpoint. No agent write tool is exposed.
- **Templates + cost view** — todo/blog/chat/store app templates with RLS included; `/admin/cost` usage vs free-tier limits.
- **Realtime** — WebSocket broadcast + presence + Postgres change streaming via logical replication, with slot self-healing and client resync events.
- **Vector search** — pgvector HNSW cosine search by vector or plain text (Gemini Embedding free tier), async embedding queue with dead-letter state.
- **Admin** — service-role SQL endpoint with safety rails, table/stats/log inspection, webhooks + scheduled jobs with attempts/backoff/dead-letter.
- **Dashboard** — single HTML file, zero external requests. Includes a read-only demo mode.
- **Utility pack (v1.7.0)** — `GET /utility/capabilities` feature/provider discovery for clients and agents, `GET /utility/openapi.json`, service-role `GET /admin/doctor` diagnostics (RLS gaps, queues, storage, backup freshness, warnings), CSV import/export for any public table (`POST /admin/csv/import|export`, dry-run + upsert, formula-injection-safe export), and bulk vector delete (`POST /vectors/delete`). Dashboard Utility tab included. Backups: `bin/backup.sh` writes a verified pg_dump with SHA-256 sidecar + per-table counts manifest, `GET /admin/backup/verify` (service_role) proves the latest dump intact (header, hash, manifest pairing, pg_restore TOC), and `bin/restore-drill.sh` runs the restore drill (scratch-database restore refuses non-drill names). Self-host PITR add-on: `bin/pitr-base-backup.sh` + `bin/pitr-archive-wal.sh` (fsync WAL archiving) + `bin/pitr-restore.sh` (timezone-required guarded point-in-time restore) + `bin/pitr-status.sh` (WAL gap check) — see `docs/PITR.md`. Hosted demo cannot PITR (no WAL access); scripts fail loudly there.
- **Modules** — pluggable Deno processes (marketplace + demo tools included as examples).

## Quickstart (Render + Neon, $0)

1. Create a free [Neon](https://neon.tech) Postgres project; enable logical replication.
2. Run `sql/neon-bootstrap.sql` against it (creates roles), then apply `sql/migrations/*.sql` in order.
3. Deploy this repo to Render (blueprint in `render.yaml`): set `FB_PG_HOST`, `FB_APP_DB_PASSWORD`, `FB_REPL_PASSWORD`, `FB_AUTHENTICATOR_PASSWORD`, `NEON_DIRECT_URL`. `FB_JWT_SECRET` is generated for you — one secret total.
4. Open `/dashboard`, paste your service_role key (minted at boot; see logs / `gateway/mint-keys.js`), or click **Try Demo**.

## Quickstart (Docker Compose, local Postgres)

```bash
cp .env.example .env   # set passwords + FB_JWT_SECRET (32+ chars)
docker compose up -d db
./bin/bootstrap-local.sh
docker compose up --build
# dashboard at http://localhost:8080/dashboard
```

Prebuilt image (gateway; bring your own Postgres as above):
`docker pull ghcr.io/jarrenmopar-star/francobase:latest`

## Using it from your app

FrancoBase speaks Supabase shapes. Point supabase-js at your instance:

```js
import { createClient } from "@supabase/supabase-js";
const supabase = createClient("https://your-francobase.example.com", ANON_KEY);
const { data } = await supabase.from("todos").select("*");
```

## Utility endpoints

```bash
curl https://your-francobase.example.com/utility/capabilities   # what's on, no secrets
curl https://your-francobase.example.com/utility/openapi.json   # FrancoBase-specific API spec
curl -H "Authorization: Bearer $SERVICE_ROLE_KEY" .../admin/doctor
curl -X POST -H "Authorization: Bearer $SERVICE_ROLE_KEY" -H 'content-type: application/json' \
  -d '{"table":"todos","limit":1000}' .../admin/csv/export
curl -X POST -H "Authorization: Bearer $SERVICE_ROLE_KEY" -H 'content-type: application/json' \
  -d '{"table":"todos","csv":"title,done\nship it,false","dry_run":true}' .../admin/csv/import
```

Set `FB_CORS_ORIGINS=https://your-app.example.com` to restrict CORS to your
frontends (exact-origin allowlist; unset = permissive for local dev). Private
storage buckets are only listed for their owner or service_role.

## Honest gaps vs Supabase

v1.8.0 is a backup-and-storage release: verified backups (`bin/backup.sh` + `GET /admin/backup/verify` + `bin/restore-drill.sh`), a self-host PITR/WAL add-on with a live drill (`bin/pitr-drill.sh`, PASS on Postgres 17), the storage CORS allowlist closed on every surface, and the storage-plus routing fix (render/TUS/S3 no longer 404 through the gateway). v1.7.0 is a utility release (capabilities/OpenAPI discovery, doctor diagnostics, CSV import/export, vector bulk delete, CORS allowlist, private-bucket metadata fix, health-probe cache from the Dec 23 scale proof). v1.6.1 was a security-hardening release: GraphQL parser hang fix, passkey CBOR bounds checks, AI base-URL SSRF guard, installer shell-interpolation and secrets-permission fixes, plus regression tests and a boot-smoke CI gate. No new features. Discord OAuth is code-ready but not live on the hosted demo yet. Phone OTP and Neon branching code shipped in v1.6.0, but hosted SMS sending and Neon branch activation still need provider credentials. Realtime is not Phoenix-protocol compatible. There is no managed PITR/read-replica/branching UI, compliance certification, support desk, or SLA yet, and CORS is permissive unless you set `FB_CORS_ORIGINS`. You operate it; free-tier hosting cold-starts after idle.

## Hosted Pro

Hosted Pro is waitlist-only; it is not available for purchase and FrancoBase does not charge users. See https://wantprompt.com/francobase.html.

## License

MIT — see [LICENSE](LICENSE).
