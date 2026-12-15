#!/usr/bin/env bash
# FrancoBase container supervisor (Render Free). Adapted from Gemini's
# skeleton: same process set, but the REAL core gateway is the public
# entry (not a proxy), and platform keys are minted at boot from the
# single shared secret — no secret ever lives in the repo or a file.
#
# Required Render env vars (see render.yaml):
#   FB_JWT_SECRET (>= 32 chars, Render generateValue)
#   FB_PG_HOST (Neon direct host, no -pooler), FB_PG_DATABASE (neondb)
#   FB_APP_DB_PASSWORD, FB_REPL_PASSWORD, FB_AUTHENTICATOR_PASSWORD
#   (URL-safe only: A-Za-z0-9-_ , 32+ chars — they go into a URI + SQL)
# Optional: FB_PG_PORT (5432), FB_PG_USER (francobase_app),
#   NEON_DIRECT_URL (kept for debugging / future tooling, not used here).
# Render sets PORT automatically. Nothing in this file prints a secret.
set -euo pipefail
: "${FB_JWT_SECRET:?FB_JWT_SECRET must be set (>= 32 chars)}"
: "${FB_PG_HOST:?FB_PG_HOST must be set (Neon direct host)}"
: "${FB_PG_DATABASE:?FB_PG_DATABASE must be set (e.g. neondb)}"
: "${FB_APP_DB_PASSWORD:?FB_APP_DB_PASSWORD must be set}"
: "${FB_REPL_PASSWORD:?FB_REPL_PASSWORD must be set}"
: "${FB_AUTHENTICATOR_PASSWORD:?FB_AUTHENTICATOR_PASSWORD must be set}"
export PORT="${PORT:-10000}"
export FB_CORE_HOST="${FB_CORE_HOST:-0.0.0.0}"
export FB_PG_PORT="${FB_PG_PORT:-5432}"
export FB_PG_USER="${FB_PG_USER:-francobase_app}"
export FB_REPL_USER="${FB_REPL_USER:-francobase_repl}"
export PGSSLMODE="${PGSSLMODE:-require}"
export FB_PG_SSLMODE=require
export FB_PG_BIN="${FB_PG_BIN:-/usr/lib/postgresql/16/bin}"
mkdir -p /app/data/storage
echo "[supervisor] node $(node --version) deno $(deno --version | head -1) postgrest $(postgrest --version)"

# Mint the platform keys (1-year JWTs) from the shared secret. The local
# .env keys are invalidated by the secret change — these replace them.
export FB_ANON_KEY="$(node /app/gateway/mint-keys.js anon)"
export FB_SERVICE_ROLE_KEY="$(node /app/gateway/mint-keys.js service_role)"
export SUPABASE_SERVICE_ROLE_KEY="$FB_SERVICE_ROLE_KEY"
# SUPABASE_URL must point at the CORE gateway (FB_CORE_URL), NOT at raw
# PostgREST. supabase-js appends /rest/v1 to this URL, and PostgREST has
# no /rest/v1 prefix (tables live at /ram, /keys, ...), so pointing it at
# PostgREST directly makes every relay store call 404 with an empty {}
# body ("store read failed: undefined"). The core strips /rest/v1 and
# proxies to PostgREST — the same arrangement as the local .env-relay,
# which points at the core on 8080. (Found live 2026-12-04: relay store
# reads/writes all failed on Render until this was fixed.)
export SUPABASE_URL="http://127.0.0.1:${PORT}"
export FB_CORE_URL="http://127.0.0.1:${PORT}"
export FB_MODULE_PORT=8200

# PostgREST config, rendered at boot from env (chmod 600, never logged).
# db-uri uses the authenticator role (member of anon/authenticated/
# service_role); PostgREST SET ROLEs per request from the caller's JWT.
cat > /app/postgrest.conf <<EOF
db-uri = "postgres://authenticator:${FB_AUTHENTICATOR_PASSWORD}@${FB_PG_HOST}:${FB_PG_PORT}/${FB_PG_DATABASE}?sslmode=require"
db-schemas = "public"
openapi-mode = "follow-privileges"
db-anon-role = "anon"
jwt-secret = "${FB_JWT_SECRET}"
db-pool = 5
db-max-rows = 1000
server-host = "127.0.0.1"
server-port = 3000
EOF
chmod 600 /app/postgrest.conf

PIDS=()
cleanup() {
  echo "[supervisor] Shutting down child processes..."
  for pid in "${PIDS[@]:-}"; do
    kill -TERM "$pid" 2>/dev/null || true
  done
  wait || true
}
trap 'cleanup; exit 0' SIGTERM SIGINT
# 1. Start PostgREST 12.2.3 (config rendered above)
postgrest /app/postgrest.conf &
PIDS+=($!)
# 3. Start realtime module (pg_recvlogical -> WebSockets) on 127.0.0.1:8200
# Least privilege: net (WS server + core REST checks), env (config),
# run (pg_recvlogical binary), read (binary lookup via stat).
deno run --allow-net --allow-env --allow-run --allow-read /app/realtime/run.ts &
PIDS+=($!)
# 4. Embedding proxy (optional): only when GEMINI_API_KEY is set. Gives
# the core text vector search (FB_EMBEDDING_URL) and drains
# vectors.pending. Restart-looped outside PIDS so a proxy crash never
# tears down the container — search degrades, everything else stays up.
if [ -n "${GEMINI_API_KEY:-}" ]; then
  export FB_EMBEDDING_URL="http://127.0.0.1:8317/v1/embeddings"
  export FB_EMBEDDING_MODEL="gemini-embedding-2"
  ( while true; do node /app/gateway/embedding-proxy.js; sleep 5; done ) &
  echo "[supervisor] embedding proxy enabled"
else
  echo "[supervisor] GEMINI_API_KEY unset — embedding proxy disabled"
fi
# 4b. Start VaultMarket module on 127.0.0.1:8300 (core routes /market -> 8300
# via config.json). FB_MARKET_PORT is explicit: FB_MODULE_PORT above is
# realtime's 8200 and market would collide with it. FB_PUBLIC_URL is the
# external origin so signed download URLs are reachable by buyers, not
# 127.0.0.1. Needs migration 016 applied to Neon (market schema + bucket).
# Apply market migration to Neon (idempotent) using the owner URL already
# in Render env — no credential ever transits chat/files. Non-fatal: if it
# fails, market health reports db:false and everything else stays up.
if [ -n "${NEON_DIRECT_URL:-}" ] && [ -f /app/sql/migrations/016_market.sql ]; then
  psql "$NEON_DIRECT_URL" -v ON_ERROR_STOP=1 -q -f /app/sql/migrations/016_market.sql     && echo "[supervisor] migration 016_market applied"     || echo "[supervisor] WARNING: migration 016_market failed"
fi
# Apply swarm game migration to Neon (idempotent, same pattern as 016).
# Non-fatal: if it fails, the game falls back to localStorage saves.
if [ -n "${NEON_DIRECT_URL:-}" ] && [ -f /app/sql/migrations/017_swarm.sql ]; then
  psql "$NEON_DIRECT_URL" -v ON_ERROR_STOP=1 -q -f /app/sql/migrations/017_swarm.sql     && echo "[supervisor] migration 017_swarm applied"     || echo "[supervisor] WARNING: migration 017_swarm failed"
fi
# Apply demo-tools migration to Neon (idempotent, same pattern as 016).
if [ -n "${NEON_DIRECT_URL:-}" ] && [ -f /app/sql/migrations/017_tools.sql ]; then
  psql "$NEON_DIRECT_URL" -v ON_ERROR_STOP=1 -q -f /app/sql/migrations/017_tools.sql \
    && echo "[supervisor] migration 017_tools applied" \
    || echo "[supervisor] WARNING: migration 017_tools failed"
fi
# Apply hygiene migration to Neon (idempotent, same pattern as 017).
if [ -n "${NEON_DIRECT_URL:-}" ] && [ -f /app/sql/migrations/018_hygiene.sql ]; then
  psql "$NEON_DIRECT_URL" -v ON_ERROR_STOP=1 -q -f /app/sql/migrations/018_hygiene.sql \
    && echo "[supervisor] migration 018_hygiene applied" \
    || echo "[supervisor] WARNING: migration 018_hygiene failed"
fi
export FB_MARKET_PORT=8300
export FB_PUBLIC_URL="${FB_PUBLIC_URL:-${RENDER_EXTERNAL_URL:-https://francobase-render.onrender.com}}"
deno run --allow-net --allow-env --allow-run --allow-read /app/market/run.ts &
PIDS+=($!)
# 4c. Start demo tools module on 127.0.0.1:8400 (core routes /tools -> 8400).
export FB_TOOLS_PORT=8400
deno run --allow-net --allow-env --allow-run --allow-read /app/tools/run.ts &
PIDS+=($!)
# 5. Start Node 24 core gateway on $PORT (the public entry)
node /app/gateway/server.js &
PIDS+=($!)
# Exit if any critical process dies so Render restarts the container.
# NOTE (2026-12-04): `wait -n` under `set -e` aborts the script before
# cleanup runs, orphaning the other children. The wait is wrapped with
# set +e and the child's exit code is propagated explicitly.
set +e
wait -n "${PIDS[@]}"
EXIT_CODE=$?
set -e
echo "[supervisor] A child exited ($EXIT_CODE); tearing down..."
cleanup
exit "$EXIT_CODE"
