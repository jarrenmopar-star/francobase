# FrancoBase on Render Free — adapted from Gemini's skeleton (AI Studio, Dec 4 2026).
# What changed vs the skeleton: the REAL core gateway (auth, storage,
# idempotency, /meta/types, rate limiting) replaces Gemini's dumb proxy;
# the REAL relay v2 and realtime module replace the stubs. See README.md.
FROM denoland/deno:bin AS deno_bin
FROM node:24-slim
ENV DEBIAN_FRONTEND=noninteractive
# Install base tools + PGDG repository for PostgreSQL 16 client.
# The core shells out to psql per query AND the realtime module needs
# pg_recvlogical — both come from postgresql-client-16.
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates \
      curl \
      gnupg \
      lsb-release \
      xz-utils \
    && install -d /usr/share/postgresql-common/pgdg \
    && curl -fsSL https://www.postgresql.org/media/keys/ACCC4CF8.asc \
       | gpg --dearmor -o /usr/share/postgresql-common/pgdg/apt.postgresql.org.gpg \
    && echo "deb [signed-by=/usr/share/postgresql-common/pgdg/apt.postgresql.org.gpg] https://apt.postgresql.org/pub/repos/apt $(lsb_release -cs)-pgdg main" \
       > /etc/apt/sources.list.d/pgdg.list \
    && apt-get update \
    && apt-get install -y --no-install-recommends postgresql-client-16 \
    && rm -rf /var/lib/apt/lists/*
# Install PostgREST 12.2.3 static x64 binary (same version as the VM).
RUN curl -fsSL https://github.com/PostgREST/postgrest/releases/download/v12.2.3/postgrest-v12.2.3-linux-static-x64.tar.xz -o /tmp/pgrst.tar.xz \
    && tar -xJf /tmp/pgrst.tar.xz -C /usr/local/bin \
    && chmod +x /usr/local/bin/postgrest \
    && rm -f /tmp/pgrst.tar.xz \
    && postgrest --version
# Install Deno binary.
COPY --from=deno_bin /deno /usr/local/bin/deno
ENV DENO_DIR=/tmp/deno-cache
ENV HOME=/tmp
WORKDIR /app
# Application code. Layout mirrors the VM tree so the core's relative
# paths work unchanged: config.json at /app, server at /app/gateway.
COPY config.json ./config.json
COPY agent.json llms.txt ./
COPY gateway ./gateway
COPY realtime ./realtime
COPY market ./market
COPY tools ./tools
COPY sql ./sql
COPY start.sh ./start.sh
RUN chmod +x /app/start.sh
# Syntax-check the Node code (no deps — stdlib only).
RUN node --check /app/gateway/server.js \
 && node --check /app/gateway/lib/db.js \
 && node --check /app/gateway/lib/jwt.js \
 && node --check /app/gateway/lib/auth.js \
 && node --check /app/gateway/lib/storage.js \
 && node --check /app/gateway/lib/admin.js \
 && node --check /app/gateway/embedding-proxy.js \
 && node --check /app/gateway/mint-keys.js
RUN deno cache /app/realtime/run.ts \
 && deno cache /app/market/run.ts \
 && deno cache /app/tools/run.ts
# Run unprivileged: /app must be writable (postgrest.conf rendered at boot,
# data/storage). Verify on first deploy that psql/deno/postgrest all start.
RUN mkdir -p /app/data/storage && chown -R node:node /app
USER node
ENV PORT=10000
EXPOSE 10000
CMD ["/app/start.sh"]
