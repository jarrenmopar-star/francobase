// FrancoBase core — admin API + vector search (2026-12-06).
// Supabase-dashboard parity surface: webhooks/jobs management, SQL
// runner, table introspection, stats, audit logs, pgvector search.
//
// Interface (wired by core/server.js):
//   const admin = require("./lib/admin");
//   if (await admin.handle(req, res, parts, url, helpers)) return;
//   helpers = { send, readJson, readBody, bearer, requireAuth, db, jwt, env }
//   handle() returns true when it handled the request (including its
//   own 4xx/5xx responses), false when the route is not ours.
//   /admin/rls-simulate stays in server.js — handle() returns false
//   for it so wiring order does not matter.
//
// Auth: every /admin/* route is service_role only. /vectors/search
// and /vectors/stats also allow authenticated; /vectors/upsert is
// service_role only (it queues embedding work / writes docs).
//
// Security decisions (do not weaken silently):
//   - kind 'sql' jobs/schedules are REJECTED (403) unless
//     FB_ALLOW_SQL_JOBS === '1'. payload.sql runs as francobase_app,
//     which is a member of service_role (SET ROLE service_role =>
//     BYPASSRLS), so an enqueue API for sql jobs is a privilege
//     escalation surface. Default off.
//   - POST /admin/sql runs as the postgres superuser (Supabase's SQL
//     editor model: dashboard = full DB access). service_role only,
//     single statement, 10s statement_timeout, optional READ ONLY
//     transaction. Anyone holding the service_role key already
//     bypasses RLS; this endpoint additionally allows DDL.
//   - Webhook secrets are never returned (has_secret boolean only).
//   - All values go through db.lit/db.num; ids are validated integers
//     (webhooks/jobs/vectors use bigserial ids, not UUIDs).
"use strict";
const http = require("http");
const https = require("https");
const net = require("net");
const crypto = require("crypto");

const VECTOR_DIMS = 1536; // vectors.docs.embedding is vector(1536) (012)
const SQL_ROW_CAP = 1000;

// ---------- small validation helpers ----------
function isPlainObject(v) {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}
function parseId(s) {
  if (!/^\d{1,18}$/.test(String(s || ""))) return null;
  const n = Number(s);
  return Number.isSafeInteger(n) && n > 0 ? n : null;
}
function clampLimit(raw, def, max) {
  const n = Number(raw);
  if (!Number.isFinite(n) || n <= 0) return def;
  return Math.min(Math.floor(n), max);
}
function clampOffset(raw) {
  const n = Number(raw);
  if (!Number.isFinite(n) || n < 0) return 0;
  return Math.min(Math.floor(n), 100000);
}
function validHttpUrl(s) {
  if (typeof s !== "string" || s.length > 2048) return false;
  try {
    const u = new URL(s);
    return u.protocol === "http:" || u.protocol === "https:";
  } catch { return false; }
}
function validEmbedding(v) {
  return Array.isArray(v) && v.length === VECTOR_DIMS &&
    v.every((x) => typeof x === "number" && Number.isFinite(x));
}
function embeddingLiteral(vec) {
  return "[" + vec.map((x) => String(x)).join(",") + "]";
}

// Strip string literals, quoted identifiers, comments and dollar-quoted
// bodies so statement-structure checks (semicolons, RETURNING, leading
// keyword) cannot be fooled by literal contents. Replaced with spaces
// (a single space per literal, so tokens stay separated).
function stripSqlLiterals(sql) {
  let out = "";
  let i = 0;
  const n = sql.length;
  while (i < n) {
    const c = sql[i];
    const c2 = sql[i + 1] || "";
    if (c === "-" && c2 === "-") { // line comment
      while (i < n && sql[i] !== "\n") i++;
      out += " ";
    } else if (c === "/" && c2 === "*") { // block comment (nestable in PG)
      let depth = 1; i += 2;
      while (i < n && depth > 0) {
        if (sql[i] === "/" && sql[i + 1] === "*") { depth++; i += 2; }
        else if (sql[i] === "*" && sql[i + 1] === "/") { depth--; i += 2; }
        else i++;
      }
      out += " ";
    } else if (c === "'" || c === '"') { // string / quoted ident ('' or "" escape)
      const q = c; i++;
      // E'...' escape strings: backslash escapes the next char.
      const isE = q === "'" && /[eE]$/.test(out.replace(/\s+$/, "").slice(-1)) &&
        !/[A-Za-z0-9_$]/.test(out.replace(/\s+$/, "").slice(-2, -1));
      while (i < n) {
        if (isE && sql[i] === "\\") { i += 2; continue; }
        if (sql[i] === q) {
          if (sql[i + 1] === q) { i += 2; continue; }
          i++; break;
        }
        i++;
      }
      out += q === "'" ? " '' " : ' "" ';
    } else if (c === "$") { // dollar-quoted string $tag$...$tag$
      const m = sql.slice(i).match(/^\$[A-Za-z_][A-Za-z0-9_]*\$|^\$\$/);
      if (m) {
        const tag = m[0];
        const end = sql.indexOf(tag, i + tag.length);
        i = end === -1 ? n : end + tag.length;
        out += " '' ";
      } else { out += c; i++; }
    } else { out += c; i++; }
  }
  return out;
}

// Minimal 5-field cron validation + next-run (same semantics as
// bin/job-worker.js: *, */n, lists, ranges, numbers).
function cronFieldOk(field, min, max) {
  return field.split(",").every((part) => {
    if (part === "*") return true;
    let m = part.match(/^\*\/(\d+)$/);
    if (m) return Number(m[1]) > 0;
    m = part.match(/^(\d+)-(\d+)(?:\/(\d+))?$/);
    if (m) return Number(m[1]) >= min && Number(m[2]) <= max && Number(m[1]) <= Number(m[2]) &&
      (m[3] === undefined || Number(m[3]) > 0);
    return /^\d+$/.test(part) && Number(part) >= min && Number(part) <= max;
  });
}
function cronValid(expr) {
  if (typeof expr !== "string") return false;
  const f = expr.trim().split(/\s+/);
  if (f.length !== 5) return false;
  const ranges = [[0, 59], [0, 23], [1, 31], [1, 12], [0, 6]];
  return f.every((field, i) => cronFieldOk(field, ranges[i][0], ranges[i][1]));
}
function cronFieldMatch(field, value, min) {
  for (const part of field.split(",")) {
    if (part === "*") return true;
    let m = part.match(/^\*\/(\d+)$/);
    if (m) { if (Number(m[1]) > 0 && (value - min) % Number(m[1]) === 0) return true; continue; }
    m = part.match(/^(\d+)-(\d+)(?:\/(\d+))?$/);
    if (m) {
      const lo = Number(m[1]), hi = Number(m[2]), step = Number(m[3] || 1);
      if (value >= lo && value <= hi && (value - lo) % step === 0) return true;
      continue;
    }
    if (Number(part) === value) return true;
  }
  return false;
}
function cronNext(expr, from) {
  const f = expr.trim().split(/\s+/);
  const d = new Date(from.getTime());
  d.setSeconds(0, 0);
  d.setMinutes(d.getMinutes() + 1);
  for (let i = 0; i < 366 * 24 * 60; i++) {
    if (cronFieldMatch(f[0], d.getMinutes(), 0) && cronFieldMatch(f[1], d.getHours(), 0) &&
        cronFieldMatch(f[2], d.getDate(), 1) && cronFieldMatch(f[3], d.getMonth() + 1, 1) &&
        cronFieldMatch(f[4], d.getDay(), 0)) return d;
    d.setMinutes(d.getMinutes() + 1);
  }
  return null;
}

function tcpUp(port, timeoutMs = 300) {
  return new Promise((resolve) => {
    const s = net.connect(port, "127.0.0.1");
    const done = (v) => { try { s.destroy(); } catch {} resolve(v); };
    s.setTimeout(timeoutMs, () => done(false));
    s.on("connect", () => done(true));
    s.on("error", () => done(false));
  });
}

// Embedding provider call — same contract as bin/vector-worker.js
// (OpenAI-compatible POST {input, model} -> data[0].embedding).
function embedText(env, text) {
  const url = env.FB_EMBEDDING_URL || "";
  const key = env.FB_EMBEDDING_KEY || "";
  const model = env.FB_EMBEDDING_MODEL || "text-embedding-3-small";
  return new Promise((resolve, reject) => {
    let u;
    try { u = new URL(url); } catch { return reject(new Error("FB_EMBEDDING_URL is not a valid URL")); }
    const lib = u.protocol === "https:" ? https : http;
    const req = lib.request({
      hostname: u.hostname, port: u.port || (u.protocol === "https:" ? 443 : 80),
      path: u.pathname + (u.search || ""), method: "POST",
      headers: {
        "content-type": "application/json",
        ...(key ? { Authorization: "Bearer " + key } : {}),
      },
      timeout: 30000,
    }, (res) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => {
        const body = Buffer.concat(chunks).toString("utf8");
        if (res.statusCode < 200 || res.statusCode >= 300) {
          return reject(new Error(`embedding provider HTTP ${res.statusCode}: ${body.slice(0, 200)}`));
        }
        try {
          const j = JSON.parse(body);
          const vec = j && j.data && j.data[0] && j.data[0].embedding;
          if (!Array.isArray(vec) || !vec.length) return reject(new Error("embedding provider returned no vector"));
          resolve(vec);
        } catch (e) { reject(new Error("embedding provider returned bad JSON: " + e.message)); }
      });
    });
    req.on("timeout", () => { req.destroy(); reject(new Error("embedding provider timeout")); });
    req.on("error", reject);
    req.end(JSON.stringify({ input: text, model }));
  });
}

// ---------- handler ----------
async function handle(req, res, parts, url, helpers) {
  const { send, readJson, requireAuth, db } = helpers;
  const env = { ...(helpers.env || {}) };
  for (const k of ["FB_EMBEDDING_URL", "FB_EMBEDDING_KEY", "FB_EMBEDDING_MODEL", "FB_ALLOW_SQL_JOBS"]) {
    if (env[k] === undefined && process.env[k] !== undefined) env[k] = process.env[k];
  }
  if (!parts || (parts[0] !== "admin" && parts[0] !== "vectors")) return false;
  if (parts[0] === "admin" && parts[1] === "rls-simulate") return false; // server.js owns it

  const fail = (status, error) => { send(res, status, { ok: false, error }); return true; };
  const auth = (roles) => {
    try { return requireAuth(req, roles); }
    catch (e) { send(res, e.status || 401, { ok: false, error: e.message }); return null; }
  };
  const body = async () => {
    try {
      const b = await readJson(req);
      if (!isPlainObject(b)) throw new Error("json object body required");
      return b;
    } catch (e) {
      send(res, e.status || 400, { ok: false, error: e.message || "bad json" });
      return null;
    }
  };
  const dbFail = (e) => fail(500, "database error: " + String(e.message || e).slice(0, 300));

  try {
    // ================= vectors =================
    if (parts[0] === "vectors") {
      if (parts[1] === "search" && parts.length === 2) {
        if (req.method !== "POST") return fail(405, "method not allowed");
        if (!auth(["authenticated", "service_role"])) return true;
        const b = await body(); if (!b) return true;
        const matchCount = clampLimit(b.match_count, 10, 100);
        const filter = b.filter === undefined ? {} : b.filter;
        if (!isPlainObject(filter)) return fail(400, "filter must be a JSON object");
        let vec = null;
        if (b.embedding !== undefined) {
          if (!validEmbedding(b.embedding)) {
            return fail(400, `embedding must be an array of ${VECTOR_DIMS} finite numbers`);
          }
          vec = b.embedding;
        } else if (typeof b.query === "string" && b.query.trim()) {
          if (b.query.length > 32000) return fail(400, "query text too long (max 32000 chars)");
          if (!env.FB_EMBEDDING_URL) {
            return fail(501, "no embedding provider configured: set FB_EMBEDDING_URL " +
              "(OpenAI-compatible /v1/embeddings) to search by query text, or pass a raw embedding array");
          }
          try { vec = await embedText(env, b.query); }
          catch (e) { return fail(502, e.message); }
          if (!validEmbedding(vec)) {
            return fail(502, `embedding provider returned ${Array.isArray(vec) ? vec.length : "no"} dims, expected ${VECTOR_DIMS}`);
          }
        } else {
          return fail(400, "pass embedding (array) or query (text)");
        }
        try {
          const rows = await db.query(
            `SELECT id, source_table, record_id, content, metadata, similarity ` +
            `FROM vectors.search(${db.lit(embeddingLiteral(vec))}::vector, ${db.num(matchCount)}, ${db.lit(JSON.stringify(filter))}::jsonb)`);
          send(res, 200, { ok: true, results: rows, count: rows.length });
        } catch (e) { return dbFail(e); }
        return true;
      }

      if (parts[1] === "upsert" && parts.length === 2) {
        if (req.method !== "POST") return fail(405, "method not allowed");
        if (!auth(["service_role"])) return true;
        const b = await body(); if (!b) return true;
        if (typeof b.content !== "string" || b.content.length > 100000) {
          return fail(400, "content (string, max 100000 chars) is required");
        }
        const metadata = b.metadata === undefined ? {} : b.metadata;
        if (!isPlainObject(metadata)) return fail(400, "metadata must be a JSON object");
        const sourceTable = b.source_table === undefined ? "api" : String(b.source_table);
        if (!/^[A-Za-z0-9_.-]{1,64}$/.test(sourceTable)) return fail(400, "invalid source_table");
        const recordId = b.id === undefined || b.id === null || b.id === ""
          ? crypto.randomUUID() : String(b.id);
        if (recordId.length > 256) return fail(400, "id too long (max 256 chars)");
        const hasEmbedding = b.embedding !== undefined;
        if (hasEmbedding && !validEmbedding(b.embedding)) {
          return fail(400, `embedding must be an array of ${VECTOR_DIMS} finite numbers`);
        }
        try {
          const rows = await db.queryReturning(
            `INSERT INTO vectors.docs (source_table, record_id, content, metadata, embedding, updated_at) ` +
            `VALUES (${db.lit(sourceTable)}, ${db.lit(recordId)}, ${db.lit(b.content)}, ` +
            `${db.lit(JSON.stringify(metadata))}::jsonb, ` +
            `${hasEmbedding ? db.lit(embeddingLiteral(b.embedding)) + "::vector" : "NULL"}, now()) ` +
            `ON CONFLICT (source_table, record_id) DO UPDATE SET content = EXCLUDED.content, ` +
            `metadata = EXCLUDED.metadata, embedding = EXCLUDED.embedding, updated_at = now() ` +
            `RETURNING id, source_table, record_id, content, metadata, (embedding IS NOT NULL) AS embedded, updated_at`);
          let queued = false;
          if (hasEmbedding) {
            await db.exec(
              `DELETE FROM vectors.pending WHERE source_table = ${db.lit(sourceTable)} AND record_id = ${db.lit(recordId)}`);
          } else {
            // 012 pattern: queue for bin/vector-worker.js. The docs row
            // above has embedding NULL until the worker embeds it, so a
            // stale vector is never searched against new content.
            await db.queryReturning(
              `INSERT INTO vectors.pending (source_table, record_id, content) ` +
              `VALUES (${db.lit(sourceTable)}, ${db.lit(recordId)}, ${db.lit(b.content)}) ` +
              `ON CONFLICT (source_table, record_id) DO UPDATE SET content = EXCLUDED.content, ` +
              `status = 'pending', attempts = 0, last_error = NULL, created_at = now() RETURNING id`);
            queued = true;
          }
          send(res, 200, { ok: true, doc: rows[0], queued_for_embedding: queued });
        } catch (e) { return dbFail(e); }
        return true;
      }

      if (parts[1] === "stats" && parts.length === 2) {
        if (req.method !== "GET") return fail(405, "method not allowed");
        if (!auth(["authenticated", "service_role"])) return true;
        try {
          const rows = await db.query(`SELECT * FROM vectors.stats()`);
          send(res, 200, {
            ok: true, ...(rows[0] || {}),
            embedding_provider_configured: !!env.FB_EMBEDDING_URL,
          });
        } catch (e) { return dbFail(e); }
        return true;
      }
      return fail(404, "unknown vectors route");
    }

    // ================= admin (service_role only) =================
    if (!auth(["service_role"])) return true;
    const route = parts[1];

    // ---------- webhooks ----------
    if (route === "webhooks") {
      const pub = (r) => ({
        id: Number(r.id), url: r.url, events: r.events || [],
        active: !!r.active, created_at: r.created_at,
        has_secret: !!r.has_secret,
      });
      const validateHook = (b, partial) => {
        const out = {};
        if (!partial || b.url !== undefined) {
          if (!validHttpUrl(b.url)) return { error: "url must be a valid http(s) URL" };
          out.url = b.url;
        }
        if (b.events !== undefined) {
          if (!Array.isArray(b.events) || b.events.length > 50 ||
              !b.events.every((e) => typeof e === "string" && e.length <= 100)) {
            return { error: "events must be an array of up to 50 strings (empty = all events)" };
          }
          out.events = b.events;
        } else if (!partial) out.events = [];
        if (b.secret !== undefined) {
          if (typeof b.secret !== "string" || b.secret.length > 500) {
            return { error: "secret must be a string (max 500 chars)" };
          }
          out.secret = b.secret;
        } else if (!partial) out.secret = "";
        if (b.active !== undefined) {
          if (typeof b.active !== "boolean") return { error: "active must be a boolean" };
          out.active = b.active;
        } else if (!partial) out.active = true;
        return { value: out };
      };
      const eventsLit = (events) =>
        events.length ? `ARRAY[${events.map((e) => db.lit(e)).join(",")}]::text[]` : `'{}'::text[]`;

      if (parts.length === 2 && req.method === "GET") {
        const limit = clampLimit(url.searchParams.get("limit"), 100, 200);
        const offset = clampOffset(url.searchParams.get("offset"));
        try {
          const rows = await db.query(
            `SELECT id, url, events, active, created_at, (secret <> '') AS has_secret ` +
            `FROM webhooks.subscriptions ORDER BY id LIMIT ${db.num(limit)} OFFSET ${db.num(offset)}`);
          send(res, 200, { ok: true, webhooks: rows.map(pub), count: rows.length });
        } catch (e) { return dbFail(e); }
        return true;
      }
      if (parts.length === 2 && req.method === "POST") {
        const b = await body(); if (!b) return true;
        const v = validateHook(b, false);
        if (v.error) return fail(400, v.error);
        try {
          const rows = await db.queryReturning(
            `INSERT INTO webhooks.subscriptions (url, events, secret, active) VALUES ` +
            `(${db.lit(v.value.url)}, ${eventsLit(v.value.events)}, ${db.lit(v.value.secret)}, ${v.value.active}) ` +
            `RETURNING id, url, events, active, created_at, (secret <> '') AS has_secret`);
          send(res, 201, { ok: true, webhook: pub(rows[0]) });
        } catch (e) { return dbFail(e); }
        return true;
      }
      if (parts.length >= 3) {
        const id = parseId(parts[2]);
        if (!id) return fail(400, "webhook id must be a positive integer");
        if (parts.length === 3 && req.method === "GET") {
          try {
            const rows = await db.query(
              `SELECT id, url, events, active, created_at, (secret <> '') AS has_secret ` +
              `FROM webhooks.subscriptions WHERE id = ${db.num(id)}`);
            if (!rows.length) return fail(404, "webhook not found");
            send(res, 200, { ok: true, webhook: pub(rows[0]) });
          } catch (e) { return dbFail(e); }
          return true;
        }
        if (parts.length === 3 && req.method === "PUT") {
          const b = await body(); if (!b) return true;
          const v = validateHook(b, true);
          if (v.error) return fail(400, v.error);
          const sets = [];
          if (v.value.url !== undefined) sets.push(`url = ${db.lit(v.value.url)}`);
          if (v.value.events !== undefined) sets.push(`events = ${eventsLit(v.value.events)}`);
          if (v.value.secret !== undefined) sets.push(`secret = ${db.lit(v.value.secret)}`);
          if (v.value.active !== undefined) sets.push(`active = ${v.value.active}`);
          if (!sets.length) return fail(400, "nothing to update");
          try {
            const rows = await db.queryReturning(
              `UPDATE webhooks.subscriptions SET ${sets.join(", ")} WHERE id = ${db.num(id)} ` +
              `RETURNING id, url, events, active, created_at, (secret <> '') AS has_secret`);
            if (!rows.length) return fail(404, "webhook not found");
            send(res, 200, { ok: true, webhook: pub(rows[0]) });
          } catch (e) { return dbFail(e); }
          return true;
        }
        if (parts.length === 3 && req.method === "DELETE") {
          try {
            const rows = await db.queryReturning(
              `DELETE FROM webhooks.subscriptions WHERE id = ${db.num(id)} RETURNING id`);
            if (!rows.length) return fail(404, "webhook not found");
            send(res, 200, { ok: true, deleted: Number(rows[0].id) });
          } catch (e) { return dbFail(e); }
          return true;
        }
        if (parts.length === 4 && parts[3] === "test" && req.method === "POST") {
          try {
            const subs = await db.query(
              `SELECT id, active FROM webhooks.subscriptions WHERE id = ${db.num(id)}`);
            if (!subs.length) return fail(404, "webhook not found");
            if (!subs[0].active) {
              return fail(409, "webhook is inactive — the worker will not deliver to it; activate it first");
            }
            const payload = JSON.stringify({
              test: true, webhook_id: id, sent_at: new Date().toISOString(),
              message: "FrancoBase webhook test delivery",
            });
            const out = await db.queryReturning(
              `INSERT INTO webhooks.outbox (event, table_name, record_id, payload) VALUES ` +
              `('webhook.test', 'webhooks', ${db.lit(String(id))}, ${db.lit(payload)}::jsonb) RETURNING id`);
            const del = await db.queryReturning(
              `INSERT INTO webhooks.deliveries (outbox_id, subscription_id) VALUES ` +
              `(${db.num(Number(out[0].id))}, ${db.num(id)}) RETURNING id, status, next_attempt_at`);
            send(res, 202, {
              ok: true, outbox_id: Number(out[0].id),
              delivery_id: Number(del[0].id), status: del[0].status,
              note: "queued — bin/webhook-worker.js delivers it on its next tick",
            });
          } catch (e) { return dbFail(e); }
          return true;
        }
        if (parts.length === 4 && parts[3] === "deliveries" && req.method === "GET") {
          const limit = clampLimit(url.searchParams.get("limit"), 50, 200);
          try {
            const subs = await db.query(`SELECT id FROM webhooks.subscriptions WHERE id = ${db.num(id)}`);
            if (!subs.length) return fail(404, "webhook not found");
            const rows = await db.query(
              `SELECT d.id, d.outbox_id, d.status, d.attempts, d.next_attempt_at, ` +
              `d.last_attempt_at, d.last_error, o.event, o.table_name, o.record_id, o.created_at ` +
              `FROM webhooks.deliveries d JOIN webhooks.outbox o ON o.id = d.outbox_id ` +
              `WHERE d.subscription_id = ${db.num(id)} ORDER BY d.id DESC LIMIT ${db.num(limit)}`);
            send(res, 200, { ok: true, deliveries: rows, count: rows.length });
          } catch (e) { return dbFail(e); }
          return true;
        }
        return fail(404, "unknown webhooks route");
      }
      return fail(405, "method not allowed");
    }

    // ---------- jobs ----------
    if (route === "jobs") {
      const sqlJobsAllowed = env.FB_ALLOW_SQL_JOBS === "1";
      const validateJob = (b) => {
        const kind = b.kind === undefined ? "http" : String(b.kind);
        if (kind !== "http" && kind !== "sql") return { error: "kind must be http or sql" };
        if (kind === "sql" && !sqlJobsAllowed) {
          return { status: 403, error: "sql jobs are disabled (set FB_ALLOW_SQL_JOBS=1 to allow; " +
            "payload.sql runs as francobase_app, which can SET ROLE service_role)" };
        }
        const payload = b.payload === undefined ? {} : b.payload;
        if (!isPlainObject(payload)) return { error: "payload must be a JSON object" };
        if (kind === "http") {
          if (!validHttpUrl(payload.url)) return { error: "http jobs need payload.url (valid http(s) URL)" };
          const method = String(payload.method || "GET").toUpperCase();
          if (!["GET", "POST", "PUT", "PATCH", "DELETE"].includes(method)) {
            return { error: "payload.method must be GET, POST, PUT, PATCH or DELETE" };
          }
          payload.method = method;
        }
        if (kind === "sql" && (typeof payload.sql !== "string" || !payload.sql.trim())) {
          return { error: "sql jobs need payload.sql" };
        }
        return { value: { kind, payload } };
      };

      if (parts.length === 2 && req.method === "GET") {
        const limit = clampLimit(url.searchParams.get("limit"), 100, 200);
        const offset = clampOffset(url.searchParams.get("offset"));
        const where = [];
        const status = url.searchParams.get("status");
        const queue = url.searchParams.get("queue");
        const kind = url.searchParams.get("kind");
        if (status) {
          if (!["pending", "running", "done", "failed", "dead"].includes(status)) {
            return fail(400, "invalid status filter");
          }
          where.push(`status = ${db.lit(status)}`);
        }
        if (queue) where.push(`queue = ${db.lit(queue.slice(0, 128))}`);
        if (kind) {
          if (kind !== "http" && kind !== "sql") return fail(400, "invalid kind filter");
          where.push(`kind = ${db.lit(kind)}`);
        }
        try {
          const rows = await db.query(
            `SELECT id, queue, kind, payload, status, attempts, max_attempts, run_at, ` +
            `created_at, started_at, finished_at, last_error FROM jobs.queue ` +
            `${where.length ? "WHERE " + where.join(" AND ") + " " : ""}` +
            `ORDER BY id DESC LIMIT ${db.num(limit)} OFFSET ${db.num(offset)}`);
          send(res, 200, { ok: true, jobs: rows, count: rows.length });
        } catch (e) { return dbFail(e); }
        return true;
      }
      if (parts.length === 2 && req.method === "POST") {
        const b = await body(); if (!b) return true;
        const v = validateJob(b);
        if (v.error) return fail(v.status || 400, v.error);
        const queue = b.queue === undefined ? "default" : String(b.queue);
        if (!queue || queue.length > 128) return fail(400, "queue must be a string (max 128 chars)");
        const maxAttempts = b.max_attempts === undefined ? 5 : Number(b.max_attempts);
        if (!Number.isInteger(maxAttempts) || maxAttempts < 1 || maxAttempts > 20) {
          return fail(400, "max_attempts must be an integer 1-20");
        }
        let runAt = "now()";
        if (b.run_at !== undefined) {
          const d = new Date(b.run_at);
          if (isNaN(d.getTime())) return fail(400, "run_at must be an ISO timestamp");
          runAt = db.lit(d.toISOString());
        }
        try {
          const rows = await db.queryReturning(
            `INSERT INTO jobs.queue (queue, kind, payload, max_attempts, run_at) VALUES ` +
            `(${db.lit(queue)}, ${db.lit(v.value.kind)}, ${db.lit(JSON.stringify(v.value.payload))}::jsonb, ` +
            `${db.num(maxAttempts)}, ${runAt}) ` +
            `RETURNING id, queue, kind, payload, status, attempts, max_attempts, run_at, created_at`);
          send(res, 201, { ok: true, job: rows[0] });
        } catch (e) { return dbFail(e); }
        return true;
      }
      if (parts.length === 3 && parts[2] === "schedules") {
        if (req.method === "GET") {
          try {
            const rows = await db.query(
              `SELECT id, name, kind, payload, cron_expr, active, last_run_at, next_run_at, created_at ` +
              `FROM jobs.schedule ORDER BY id LIMIT 200`);
            send(res, 200, { ok: true, schedules: rows, count: rows.length });
          } catch (e) { return dbFail(e); }
          return true;
        }
        if (req.method === "POST") {
          const b = await body(); if (!b) return true;
          const name = String(b.name || "");
          if (!name || name.length > 128) return fail(400, "name is required (max 128 chars)");
          if (!cronValid(b.cron_expr)) {
            return fail(400, "cron_expr must be a valid 5-field cron expression (min hour dom month dow)");
          }
          const v = validateJob(b);
          if (v.error) return fail(v.status || 400, v.error);
          const active = b.active === undefined ? true : b.active;
          if (typeof active !== "boolean") return fail(400, "active must be a boolean");
          const next = cronNext(b.cron_expr, new Date());
          if (!next) return fail(400, "cron_expr never matches in the next year");
          try {
            const rows = await db.queryReturning(
              `INSERT INTO jobs.schedule (name, kind, payload, cron_expr, active, next_run_at) VALUES ` +
              `(${db.lit(name)}, ${db.lit(v.value.kind)}, ${db.lit(JSON.stringify(v.value.payload))}::jsonb, ` +
              `${db.lit(b.cron_expr.trim())}, ${active}, ${db.lit(next.toISOString())}) ` +
              `RETURNING id, name, kind, payload, cron_expr, active, last_run_at, next_run_at, created_at`);
            send(res, 201, { ok: true, schedule: rows[0] });
          } catch (e) {
            if (/duplicate key|unique/i.test(e.message)) return fail(409, "a schedule with that name already exists");
            return dbFail(e);
          }
          return true;
        }
        return fail(405, "method not allowed");
      }
      if (parts.length === 4 && parts[2] === "schedules" && req.method === "DELETE") {
        const id = parseId(parts[3]);
        if (!id) return fail(400, "schedule id must be a positive integer");
        try {
          const rows = await db.queryReturning(
            `DELETE FROM jobs.schedule WHERE id = ${db.num(id)} RETURNING id`);
          if (!rows.length) return fail(404, "schedule not found");
          send(res, 200, { ok: true, deleted: Number(rows[0].id) });
        } catch (e) { return dbFail(e); }
        return true;
      }
      if (parts.length === 3 && (req.method === "GET" || req.method === "DELETE")) {
        const id = parseId(parts[2]);
        if (!id) return fail(400, "job id must be a positive integer");
        try {
          if (req.method === "GET") {
            const rows = await db.query(
              `SELECT id, queue, kind, payload, status, attempts, max_attempts, run_at, ` +
              `created_at, started_at, finished_at, last_error FROM jobs.queue WHERE id = ${db.num(id)}`);
            if (!rows.length) return fail(404, "job not found");
            send(res, 200, { ok: true, job: rows[0] });
          } else {
            const rows = await db.queryReturning(
              `DELETE FROM jobs.queue WHERE id = ${db.num(id)} AND status = 'pending' RETURNING id`);
            if (!rows.length) {
              const existing = await db.query(
                `SELECT status FROM jobs.queue WHERE id = ${db.num(id)}`);
              if (!existing.length) return fail(404, "job not found");
              return fail(409, `only pending jobs can be cancelled (this one is ${existing[0].status})`);
            }
            send(res, 200, { ok: true, cancelled: Number(rows[0].id) });
          }
        } catch (e) { return dbFail(e); }
        return true;
      }
      return fail(404, "unknown jobs route");
    }

    // ---------- SQL runner ----------
    if (route === "sql" && parts.length === 2) {
      if (req.method !== "POST") return fail(405, "method not allowed");
      const b = await body(); if (!b) return true;
      const rawQuery = typeof b.query === "string" ? b.query : "";
      if (!rawQuery.trim()) return fail(400, "query is required");
      if (rawQuery.length > 100000) return fail(400, "query too long (max 100000 chars)");
      const readOnly = b.read_only === true;
      const stripped = stripSqlLiterals(rawQuery);
      const trimmedStripped = stripped.trim().replace(/;+\s*$/, "");
      if (!trimmedStripped) return fail(400, "query is required");
      if (trimmedStripped.includes(";")) {
        return fail(400, "single statement only — multiple statements are rejected");
      }
      if (/^\s*\\/.test(rawQuery)) return fail(400, "psql meta-commands are not allowed");
      const kw = (trimmedStripped.match(/^\s*\(?\s*([A-Za-z]+)/) || [])[1] || "";
      const first = kw.toUpperCase();
      if (["BEGIN", "COMMIT", "ROLLBACK", "START", "END", "VACUUM", "COPY", "LISTEN", "NOTIFY"].includes(first)) {
        return fail(400, `${first} is not allowed in the SQL runner`);
      }
      // Remove one trailing semicolon from the real query (structure was
      // validated on the stripped copy; a ';' inside a literal is safe).
      const stmt = rawQuery.trim().replace(/;\s*$/, "");
      const isSelect = ["SELECT", "WITH", "TABLE", "VALUES"].includes(first);
      const isDml = ["INSERT", "UPDATE", "DELETE", "MERGE"].includes(first);
      const hasReturning = /\bRETURNING\b/i.test(trimmedStripped);
      let inner;
      let countOnly = false;
      if (isSelect || (isDml && hasReturning)) {
        inner = `SELECT COALESCE(json_agg(row_to_json(_q)), '[]'::json) FROM ` +
          `(SELECT * FROM (${stmt}) _src LIMIT ${SQL_ROW_CAP + 1}) _q`;
        if (isDml) {
          // Data-modifying statements cannot be a FROM subquery; CTE form.
          inner = `WITH _r AS (${stmt}) SELECT COALESCE(json_agg(row_to_json(_q)), '[]'::json) ` +
            `FROM (SELECT * FROM _r LIMIT ${SQL_ROW_CAP + 1}) _q`;
        }
      } else if (isDml) {
        countOnly = true;
        inner = `WITH _r AS (${stmt} RETURNING 1 AS _one) ` +
          `SELECT COALESCE(json_agg(row_to_json(_q)), '[]'::json) FROM (SELECT * FROM _r) _q`;
      } else {
        inner = stmt; // DDL / EXPLAIN / SHOW / SET / GRANT ... plain
      }
      const script =
        `${readOnly ? "BEGIN READ ONLY" : "BEGIN"}; ` +
        `SET LOCAL statement_timeout = '10s'; ${inner}; ` +
        `${readOnly ? "ROLLBACK" : "COMMIT"};`;
      const started = Date.now();
      try {
        const out = await db.psql(script, { user: "postgres" });
        const ms = Date.now() - started;
        const jsonLine = out.trim().split("\n").reverse()
          .find((l) => l.trim().startsWith("["));
        let rows = [];
        if (jsonLine) { try { rows = JSON.parse(jsonLine); } catch { rows = []; } }
        if (countOnly) {
          send(res, 200, { ok: true, rows: [], row_count: rows.length, truncated: false, ms, read_only: readOnly });
        } else {
          const truncated = rows.length > SQL_ROW_CAP;
          if (truncated) rows = rows.slice(0, SQL_ROW_CAP);
          send(res, 200, { ok: true, rows, row_count: rows.length, truncated, ms, read_only: readOnly });
        }
      } catch (e) {
        const msg = String(e.message || e).replace(/^psql failed:\s*/, "").slice(0, 500);
        return fail(400, "sql error: " + msg);
      }
      return true;
    }

    // ---------- tables introspection ----------
    if (route === "tables" && parts.length === 2) {
      if (req.method !== "GET") return fail(405, "method not allowed");
      try {
        // ::jsonb casts matter: json_agg of a composite pretty-prints
        // multi-line JSON, which db.query's last-line parse cannot read.
        const tables = await db.query(
          `SELECT c.relname::text AS name, c.reltuples::bigint AS row_estimate, ` +
          `c.relrowsecurity AS rls_enabled, ` +
          `COALESCE((SELECT json_agg(p.polname::text ORDER BY p.polname)::jsonb FROM pg_policy p ` +
          `WHERE p.polrelid = c.oid), '[]'::jsonb) AS policies, ` +
          `COALESCE((SELECT json_agg(col ORDER BY col.ordinal)::jsonb FROM (` +
          `SELECT a.attname::text AS name, format_type(a.atttypid, a.atttypmod) AS type, ` +
          `(NOT a.attnotnull) AS nullable, a.attnum AS ordinal, ` +
          `EXISTS (SELECT 1 FROM pg_constraint con WHERE con.conrelid = c.oid ` +
          `AND con.contype = 'p' AND a.attnum = ANY(con.conkey)) AS pk, ` +
          `pg_get_expr(ad.adbin, ad.adrelid) AS "default" ` +
          `FROM pg_attribute a LEFT JOIN pg_attrdef ad ON ad.adrelid = c.oid AND ad.adnum = a.attnum ` +
          `WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped) col), '[]'::jsonb) AS columns ` +
          `FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace ` +
          `WHERE n.nspname = 'public' AND c.relkind = 'r' ORDER BY c.relname`);
        for (const t of tables) {
          t.columns = (t.columns || []).map(({ ordinal, ...rest }) => rest);
          t.row_count = Number(t.row_estimate);
          t.row_count_exact = false;
          // Exact count for small (or never-analyzed) tables.
          if (t.row_estimate < 10000 && /^[a-z_][a-z0-9_]*$/.test(t.name)) {
            try {
              const c = await db.query(
                `SELECT count(*)::bigint AS n FROM public.${db.ident(t.name)}`);
              t.row_count = Number(c[0].n);
              t.row_count_exact = true;
            } catch { /* keep estimate */ }
          }
          delete t.row_estimate;
        }
        send(res, 200, { ok: true, schema: "public", tables, count: tables.length });
      } catch (e) { return dbFail(e); }
      return true;
    }

    // ---------- stats ----------
    if (route === "stats" && parts.length === 2) {
      if (req.method !== "GET") return fail(405, "method not allowed");
      const safe = async (sql) => {
        try { const r = await db.query(sql); return r[0] || null; } catch { return null; }
      };
      try {
        const [dbSize, topTables, users, storage, jobs, hooks, vectors, audit] =
          await Promise.all([
            safe(`SELECT pg_database_size(current_database())::bigint AS bytes, ` +
              `current_database()::text AS name, version()::text AS version`),
            (async () => {
              try {
                return await db.query(
                  `SELECT n.nspname::text AS schema, c.relname::text AS name, ` +
                  `pg_total_relation_size(c.oid)::bigint AS bytes, c.reltuples::bigint AS row_estimate ` +
                  `FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace ` +
                  `WHERE c.relkind = 'r' AND n.nspname NOT IN ('pg_catalog', 'information_schema') ` +
                  `ORDER BY pg_total_relation_size(c.oid) DESC LIMIT 20`);
              } catch { return []; }
            })(),
            safe(`SELECT count(*)::bigint AS n FROM auth.users`),
            safe(`SELECT count(*)::bigint AS objects, COALESCE(sum(size), 0)::bigint AS bytes FROM storage.objects`),
            safe(`SELECT count(*) FILTER (WHERE status = 'pending')::bigint AS pending, ` +
              `count(*) FILTER (WHERE status = 'running')::bigint AS running, ` +
              `count(*) FILTER (WHERE status = 'failed')::bigint AS failed, ` +
              `count(*) FILTER (WHERE status = 'dead')::bigint AS dead, ` +
              `count(*)::bigint AS total FROM jobs.queue`),
            safe(`SELECT count(*)::bigint AS total, count(*) FILTER (WHERE active)::bigint AS active ` +
              `FROM webhooks.subscriptions`),
            safe(`SELECT * FROM vectors.stats()`),
            safe(`SELECT count(*)::bigint AS n FROM audit.logs`),
          ]);
        const [pgrstUp, relayUp, realtimeUp] = await Promise.all([
          tcpUp(Number(env.FB_PGRST_PORT || 3000)),
          tcpUp(Number(env.FB_RELAY_PORT || 8100)),
          tcpUp(Number(env.FB_REALTIME_PORT || 8200)),
        ]);
        send(res, 200, {
          ok: true,
          database: dbSize ? {
            name: dbSize.name, size_bytes: Number(dbSize.bytes),
            version: String(dbSize.version || "").split(" on ")[0],
          } : null,
          tables_top: topTables,
          counts: {
            users: users ? Number(users.n) : null,
            storage_objects: storage ? Number(storage.objects) : null,
            storage_bytes: storage ? Number(storage.bytes) : null,
            jobs_pending: jobs ? Number(jobs.pending) : null,
            jobs,
            webhooks: hooks ? Number(hooks.total) : null,
            webhooks_active: hooks ? Number(hooks.active) : null,
            vectors,
            audit_logs: audit ? Number(audit.n) : null,
          },
          modules: {
            postgrest: { port: Number(env.FB_PGRST_PORT || 3000), up: pgrstUp },
            relay: { port: Number(env.FB_RELAY_PORT || 8100), up: relayUp },
            realtime: { port: Number(env.FB_REALTIME_PORT || 8200), up: realtimeUp },
          },
          embedding_provider_configured: !!env.FB_EMBEDDING_URL,
          sql_jobs_enabled: env.FB_ALLOW_SQL_JOBS === "1",
        });
      } catch (e) { return dbFail(e); }
      return true;
    }

    // ---------- audit logs ----------
    if (route === "logs" && parts.length === 2) {
      if (req.method !== "GET") return fail(405, "method not allowed");
      const limit = clampLimit(url.searchParams.get("limit"), 100, 500);
      const where = [];
      const table = url.searchParams.get("table");
      const operation = url.searchParams.get("operation");
      if (table) where.push(`table_name = ${db.lit(table.slice(0, 128))}`);
      if (operation) {
        if (!["INSERT", "UPDATE", "DELETE"].includes(operation.toUpperCase())) {
          return fail(400, "operation must be INSERT, UPDATE or DELETE");
        }
        where.push(`operation = ${db.lit(operation.toUpperCase())}`);
      }
      try {
        const rows = await db.query(
          `SELECT id, table_name, operation, record_id, user_id, old_data, new_data, diff, created_at ` +
          `FROM audit.logs ${where.length ? "WHERE " + where.join(" AND ") + " " : ""}` +
          `ORDER BY created_at DESC, id DESC LIMIT ${db.num(limit)}`);
        send(res, 200, { ok: true, logs: rows, count: rows.length });
      } catch (e) { return dbFail(e); }
      return true;
    }

    return fail(404, "unknown admin route");
  } catch (e) {
    if (!res.headersSent) send(res, e.status || 500, { ok: false, error: e.message || "admin error" });
    return true;
  }
}

module.exports = { handle };
