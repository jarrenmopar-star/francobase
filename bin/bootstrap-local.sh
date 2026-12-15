#!/usr/bin/env bash
# One-time local bootstrap for docker compose: creates roles/extensions,
# then applies migrations in order. Run AFTER `docker compose up -d db`
# and BEFORE first `docker compose up` of the app (or just re-run; role
# creation is idempotent, migrations are applied once each via a marker
# table check inside psql).
set -euo pipefail
cd "$(dirname "$0")/.."
set -a; [ -f .env ] && . ./.env; set +a
: "${FB_PG_SUPER_PASSWORD:?set in .env}"
: "${FB_AUTHENTICATOR_PASSWORD:?set in .env}"
: "${FB_APP_DB_PASSWORD:?set in .env}"
: "${FB_REPL_PASSWORD:?set in .env}"
PSQL=(docker compose exec -T -e PGPASSWORD="$FB_PG_SUPER_PASSWORD" db
      psql -h 127.0.0.1 -U postgres -d francobase)
"${PSQL[@]}" -v auth_pw="$FB_AUTHENTICATOR_PASSWORD" \
  -v app_pw="$FB_APP_DB_PASSWORD" -v repl_pw="$FB_REPL_PASSWORD" \
  < sql/neon-bootstrap.sql
for f in sql/migrations/*.sql; do
  echo "applying $f"
  "${PSQL[@]}" -v ON_ERROR_STOP=1 -q < "$f" || echo "WARN: $f failed (may already be applied)"
done
"${PSQL[@]}" -q < sql/neon-grants-fixup.sql || true
echo "bootstrap done — now: docker compose up --build"
