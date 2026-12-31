// FrancoBase v1 — core gateway: auth (JWT), storage, REST proxy (PostgREST),
// function proxy (Deno modules), module registry. Node stdlib only, no deps.
//
// Ports: core 8080 | PostgREST 3000 | relay (Deno) 8100 | Postgres 5432.
// All state lives in Postgres (auth schema) + disk (storage buckets).
// Secrets live in ../../.env (chmod 600). Never log tokens or secrets.
"use strict";
const http = require("http");
const net = require("net");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const FB = path.join(__dirname, "..");
const db = require("./lib/db");
const { loadEnv, lit, query, queryReturning, queryAs, queryAsRollback, exec } = db;
const jwt = require("./lib/jwt");
// Supabase-parity libs (2026-12-06): auth v2, storage v2, admin API.
const authLib = require("./lib/auth");
const storageLib = require("./lib/storage");
const adminLib = require("./lib/admin");
const aiLib = require("./lib/ai");
const functionsLib = require("./lib/functions");
const graphqlLib = require("./lib/graphql");
const storagePlusLib = require("./lib/storage-plus");
const templatesLib = require("./lib/templates");
const passkeyLib = require("./lib/passkey");
const branchesPhoneLib = require("./lib/branches-phone");
const utilityLib = require("./lib/utility");

const ENV = loadEnv();
const CONFIG = JSON.parse(fs.readFileSync(path.join(FB, "config.json"), "utf8"));
const CORE_PORT = Number(process.env.PORT) || (CONFIG.ports && CONFIG.ports.core) || 8080;
const PGRST_PORT = (CONFIG.ports && CONFIG.ports.postgrest) || 3000;
const STORAGE_ROOT = path.join(FB, "data", "storage");
const JWT_SECRET = ENV.FB_JWT_SECRET;
if (!JWT_SECRET) { console.error("FATAL: FB_JWT_SECRET missing from .env"); process.exit(1); }
if (String(JWT_SECRET).length < 32) console.error("WARNING: FB_JWT_SECRET is shorter than 32 chars — rotate to a 32+ char secret");


// ---------- helpers ----------
function corsEnv() {
  const e = { ...ENV };
  for (const k of ["FB_CORS_ORIGINS", "FB_DEMO"]) {
    if (process.env[k] !== undefined) e[k] = process.env[k];
  }
  return e;
}
function send(res, status, obj) {
  const body = typeof obj === "string" ? obj : JSON.stringify(obj);
  res.writeHead(status, {
    "content-type": typeof obj === "string" ? "text/html; charset=utf-8" : "application/json",
    ...utilityLib.corsHeaders(res.req, corsEnv()),
  });
  res.end(body);
}
function readBody(req, limit = 50 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on("data", (c) => {
      size += c.length;
      if (size > limit) { req.destroy(); reject(new Error("body too large")); return; }
      chunks.push(c);
    });
    req.on("end", () => resolve(Buffer.concat(chunks)));
    req.on("error", reject);
  });
}
async function readJson(req) {
  const buf = await readBody(req, 1024 * 1024);
  if (!buf.length) return {};
  let parsed;
  try { parsed = JSON.parse(buf.toString("utf8")); } catch { throw Object.assign(new Error("bad json"), { status: 400 }); }
  // JSON null/array/scalar bodies crashed handlers dereferencing body.*
  // (500 on bad input). Every route here expects an object.
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw Object.assign(new Error("json body must be an object"), { status: 400 });
  }
  return parsed;
}
function bearer(req) {
  const h = req.headers.authorization || "";
  const m = h.match(/^Bearer\s+(.+)$/i);
  return m ? m[1] : null;
}
function requireAuth(req, roles) {
  const token = bearer(req);
  if (!token) throw Object.assign(new Error("missing bearer token"), { status: 401 });
  let claims;
  try { claims = jwt.verify(token, JWT_SECRET); }
  catch (e) { throw Object.assign(new Error("invalid token: " + e.message), { status: 401 }); }
  if (roles && !roles.includes(claims.role)) {
    throw Object.assign(new Error("role " + claims.role + " not allowed here"), { status: 403 });
  }
  return claims;
}

// ---------- rate limiting (in-memory, per IP) ----------
// Stress-test finding: 5 wrong-password logins in <1s all returned 401 —
// no throttle, no lockout, online brute force was wide open.
const RATE = new Map();
function rateLimited(ip, route, max = 10, windowMs = 5 * 60 * 1000) {
  const now = Date.now();
  const key = ip + ":" + route;
  let arr = RATE.get(key) || [];
  arr = arr.filter((t) => now - t < windowMs);
  if (arr.length >= max) return true;
  arr.push(now);
  RATE.set(key, arr);
  return false;
}

// ---------- gateway rate limiting (2026-12-04) ----------
// Per-IP 300 req/min + per-authenticated-user 600 req/min on ALL routes
// (the auth-route limiter above stays as the stricter login/register cap).
// Loopback is exempt — health checks and the watchdog run locally.
// In-memory + per-process: fine for a single instance (documented limit).
const GLOBAL_RATE = new Map();
// Bound rate-map growth: rotating IPs/XFF values otherwise leak one entry
// per key forever. Hourly sweep drops keys idle past their window.
setInterval(() => {
  const now = Date.now();
  for (const [k, arr] of GLOBAL_RATE) {
    const kept = arr.filter((t) => now - t < 60000);
    if (kept.length) GLOBAL_RATE.set(k, kept); else GLOBAL_RATE.delete(k);
  }
  for (const [k, arr] of RATE) {
    const kept = arr.filter((t) => now - t < 5 * 60 * 1000);
    if (kept.length) RATE.set(k, kept); else RATE.delete(k);
  }
}, 3600 * 1000).unref();
// Client IP behind a proxy (Render router / mailbox relay). Ingress is
// always a reverse proxy that sets X-Forwarded-For with the real client
// IP first, so the first XFF entry is the client. Without this, every
// public user shares one socket IP and one rate-limit bucket.
function clientIp(req) {
  const xff = req.headers["x-forwarded-for"];
  if (typeof xff === "string" && xff.trim()) {
    const first = xff.split(",")[0].trim();
    if (first) return first;
  }
  return req.socket.remoteAddress || "unknown";
}
function globalRateLimited(req) {
  // Health checks must never 429 — a rate-limited /health is a
  // self-inflicted restart loop on Render and false alarms locally.
  try { if (new URL(req.url, "http://127.0.0.1").pathname === "/health") return false; } catch {}
  // Loopback exemption is decided by the SOCKET, never X-Forwarded-For:
  // XFF is caller-controlled, so "X-Forwarded-For: 127.0.0.1" used to
  // exempt any remote caller from the global rate limit entirely.
  const sock = req.socket.remoteAddress || "";
  if (sock === "127.0.0.1" || sock === "::1" || sock === "::ffff:127.0.0.1") return false;
  const ip = clientIp(req);
  const now = Date.now();
  const keys = ["ip:" + ip];
  const tok = bearer(req);
  if (tok) {
    try { const c = jwt.verify(tok, JWT_SECRET); if (c && c.sub) keys.push("user:" + c.sub); } catch {}
  }
  for (const key of keys) {
    const max = key.startsWith("user:") ? 600 : 300;
    let arr = (GLOBAL_RATE.get(key) || []).filter((t) => now - t < 60000);
    if (arr.length >= max) return true;
    arr.push(now);
    GLOBAL_RATE.set(key, arr);
  }
  return false;
}

// ---------- refresh-token pruning (2026-12-04) ----------
// Expired + long-revoked refresh tokens accumulate forever otherwise.
// Runs at startup and hourly; never crashes the core on failure.
async function pruneRefreshTokens() {
  try {
    const rows = await query(`SELECT auth.prune_refresh_tokens() AS pruned`);
    const n = rows[0] ? Number(rows[0].pruned) : 0;
    if (n > 0) console.log(`pruned ${n} refresh tokens`);
  } catch (e) { console.error("refresh-token prune failed: " + e.message); }
}

// ---------- proxy ----------
// 2026-12-04 (F9 fix): the gateway streams proxy bodies, so a 12 MB POST
// used to sail through to PostgREST. Cap: 10 MB. Content-Length is checked
// up front (413 before any byte is proxied); chunked bodies are counted
// while streaming and cut off at the limit.
const PROXY_BODY_LIMIT = 10 * 1024 * 1024;
function proxy(req, res, port, stripPrefix, timeoutMs = 60000) {
  const clen = Number(req.headers["content-length"]);
  if (Number.isFinite(clen) && clen > PROXY_BODY_LIMIT) {
    return send(res, 413, { ok: false, error: "request body too large (max 10 MB)" });
  }
  const targetPath = stripPrefix && req.url.startsWith(stripPrefix)
    ? req.url.slice(stripPrefix.length) || "/"
    : req.url;
  const headers = { ...req.headers, host: `127.0.0.1:${port}` };
  let up;
  let bytes = 0;
  let aborted = false;
  const onData = (c) => {
    bytes += c.length;
    if (bytes > PROXY_BODY_LIMIT && !aborted) {
      aborted = true;
      try { req.unpipe(up); } catch {}
      try { up.destroy(); } catch {}
      if (!res.headersSent) send(res, 413, { ok: false, error: "request body too large (max 10 MB)" });
      else { try { res.destroy(); } catch {} }
    }
  };
  req.on("data", onData);
  up = http.request(
    { host: "127.0.0.1", port, method: req.method, path: targetPath, headers, timeout: timeoutMs },
    (upRes) => {
      const hdrs = { ...upRes.headers, ...utilityLib.corsHeaders(req, corsEnv()), "access-control-allow-headers": "*", "access-control-allow-methods": "GET, POST, PUT, DELETE, OPTIONS" };
      delete hdrs["content-length"]; // body may be re-framed by pipe; keep chunked safe
      res.writeHead(upRes.statusCode || 502, hdrs);
      upRes.pipe(res);
    });
  up.on("timeout", () => {
    up.destroy();
    if (!res.headersSent) send(res, 504, { ok: false, error: "upstream timeout" });
    else { try { res.destroy(); } catch {} }
  });
  up.on("error", (e) => {
    if (!res.headersSent) send(res, 502, { ok: false, error: "upstream unavailable" });
    else { try { res.destroy(); } catch {} }
  });
  req.on("error", () => { try { up.destroy(); } catch {} });
  req.pipe(up);
}

// ---------- idempotency keys (2026-12-04) ----------
// Mutating REST requests carrying an Idempotency-Key header are cached:
// the first response (status + body) is stored in public.idempotency_keys
// scoped per user; a retry with the same key + same payload returns the
// stored response instead of running the request again (no duplicate
// records). Same key + different payload -> 422. 5xx responses are never
// cached. If the idempotency table is unavailable the request proceeds
// normally (fail open — the DB being down means PostgREST is down too).
const IDEM_TTL_HOURS = 24;
function idemFingerprint(method, path, bodyBuf) {
  return crypto.createHash("sha256").update(method + "\n" + path + "\n").update(bodyBuf).digest("hex");
}
async function idemLookup(userSub, key) {
  try {
    await exec(`DELETE FROM public.idempotency_keys WHERE expires_at < now()`);
    const rows = await query(
      `SELECT status, body, content_type, request_hash FROM public.idempotency_keys WHERE user_sub = ${lit(userSub)} AND key = ${lit(key)}`);
    return rows[0] || null;
  } catch (e) { console.error("idempotency lookup failed (fail open): " + e.message); return null; }
}
async function idemStore(userSub, key, method, path, hash, status, body, contentType) {
  try {
    await queryReturning(
      `INSERT INTO public.idempotency_keys (key, user_sub, method, path, request_hash, status, body, content_type, expires_at) ` +
      `VALUES (${lit(key)}, ${lit(userSub)}, ${lit(method)}, ${lit(path)}, ${lit(hash)}, ${Number(status)}, ${lit(body)}, ${lit(contentType)}, now() + INTERVAL '${IDEM_TTL_HOURS} hours') ` +
      `ON CONFLICT (user_sub, key) DO NOTHING RETURNING key`);
  } catch (e) { console.error("idempotency store failed: " + e.message); }
}
// Same as proxy(), but with a pre-buffered request body and a buffered
// upstream response (needed to cache it for idempotency). The response is
// stored via storeFn(status, body, contentType) before being sent.
function proxyBuffered(req, res, port, stripPrefix, bodyBuf, storeFn, timeoutMs = 60000) {
  const targetPath = stripPrefix && req.url.startsWith(stripPrefix)
    ? req.url.slice(stripPrefix.length) || "/"
    : req.url;
  const headers = { ...req.headers, host: `127.0.0.1:${port}`, "content-length": String(bodyBuf.length) };
  delete headers["transfer-encoding"];
  const up = http.request(
    { host: "127.0.0.1", port, method: req.method, path: targetPath, headers, timeout: timeoutMs },
    (upRes) => {
      const chunks = [];
      upRes.on("data", (c) => chunks.push(c));
      upRes.on("end", async () => {
        const body = Buffer.concat(chunks).toString("utf8");
        const ct = upRes.headers["content-type"] || "application/json";
        if ((upRes.statusCode || 502) < 500) {
          try { await storeFn(upRes.statusCode || 502, body, ct); } catch (e) { console.error("idempotency store failed: " + e.message); }
        }
        res.writeHead(upRes.statusCode || 502, {
          "content-type": ct,
          ...utilityLib.corsHeaders(req, corsEnv()),
          "access-control-allow-headers": "*",
          "access-control-allow-methods": "GET, POST, PUT, DELETE, OPTIONS",
        });
        res.end(body);
      });
    });
  up.on("timeout", () => {
    up.destroy();
    if (!res.headersSent) send(res, 504, { ok: false, error: "upstream timeout" });
    else { try { res.destroy(); } catch {} }
  });
  up.on("error", (e) => {
    if (!res.headersSent) send(res, 502, { ok: false, error: "upstream unavailable" });
    else { try { res.destroy(); } catch {} }
  });
  up.end(bodyBuf);
}
// Idempotent REST handler: buffer the body, check the cache, replay or
// run + store. Only for mutating methods with an Idempotency-Key header.
async function handleIdempotentRest(req, res, stripPrefix, idemKey) {
  const userSub = (() => {
    const tok = bearer(req);
    // Scope anonymous keys per client IP: a bare "anon" bucket let one
    // unauthenticated caller replay/block another's idempotent response.
    if (!tok) return "anon:" + clientIp(req);
    try { const c = jwt.verify(tok, JWT_SECRET); return c.sub || "anon:" + clientIp(req); } catch { return "anon:" + clientIp(req); }
  })();
  let bodyBuf;
  try {
    bodyBuf = await readBody(req, PROXY_BODY_LIMIT);
  } catch (e) {
    return send(res, 413, { ok: false, error: "request body too large (max 10 MB)" });
  }
  const hash = idemFingerprint(req.method, req.url, bodyBuf);
  const cached = await idemLookup(userSub, idemKey);
  if (cached) {
    if (cached.request_hash !== hash) {
      return send(res, 422, { ok: false, error: "Idempotency-Key reused with a different payload" });
    }
    res.writeHead(Number(cached.status), {
      "content-type": cached.content_type || "application/json",
      ...utilityLib.corsHeaders(req, corsEnv()),
      "access-control-allow-headers": "*",
      "access-control-allow-methods": "GET, POST, PUT, DELETE, OPTIONS",
      "x-idempotency-replayed": "true",
    });
    return res.end(cached.body || "");
  }
  const storeFn = (status, body, ct) => idemStore(userSub, idemKey, req.method, req.url, hash, status, body, ct);
  return proxyBuffered(req, res, PGRST_PORT, stripPrefix, bodyBuf, storeFn);
}

// ---------- type generation (2026-12-04) ----------
// GET /meta/types — strict TypeScript Database['public']['Tables'] defs,
// generated from PostgREST's own OpenAPI document (the honest source) +
// pg_catalog for views/enums/functions. No hand-maintained schema.
function openApiPropToTs(prop) {
  if (!prop || typeof prop !== "object") return "unknown";
  if (prop.$ref) return prop.$ref.split("/").pop();
  const types = Array.isArray(prop.type) ? prop.type : [prop.type];
  const base = types.find((t) => t && t !== "null") || "unknown";
  let ts;
  switch (base) {
    case "string": ts = "string"; break;
    case "integer": case "number": ts = "number"; break;
    case "boolean": ts = "boolean"; break;
    case "array": ts = openApiPropToTs(prop.items || {}) + "[]"; break;
    case "object": ts = "Record<string, unknown>"; break;
    default: ts = "unknown";
  }
  if (types.includes("null")) ts += " | null";
  return ts;
}
function pgTypeToTs(pgType) {
  const t = String(pgType || "").toLowerCase().replace(/\(.*\)/, "").trim();
  if (/int|serial/.test(t)) return "number";
  if (/numeric|decimal|real|double|money/.test(t)) return "number";
  if (/bool/.test(t)) return "boolean";
  if (/json/.test(t)) return "unknown";
  if (/timestamp|date|time|interval|uuid|text|char|varchar|bytea|inet|macaddr/.test(t)) return "string";
  if (/^vector/.test(t)) return "number[]";
  if (t.startsWith("_")) return pgTypeToTs(t.slice(1)) + "[]";
  return "unknown";
}
async function metaTypes() {
  const openapi = await new Promise((resolve, reject) => {
    http.get({ host: "127.0.0.1", port: PGRST_PORT, path: "/", headers: { Accept: "application/openapi+json", Authorization: `Bearer ${ENV.FB_SERVICE_ROLE_KEY}` }, timeout: 5000 }, (r) => {
      const chunks = [];
      r.on("data", (c) => chunks.push(c));
      r.on("end", () => { try { resolve(JSON.parse(Buffer.concat(chunks).toString("utf8"))); } catch (e) { reject(new Error("PostgREST OpenAPI was not JSON: " + e.message)); } });
    }).on("error", (e) => reject(new Error("PostgREST unreachable: " + e.message)));
  });
  const defs = (openapi && openapi.definitions) || {};
  if (!Object.keys(defs).length) throw new Error("PostgREST OpenAPI has no definitions");
  const views = new Set((await query(`SELECT viewname AS n FROM pg_views WHERE schemaname = 'public'`)).map((r) => r.n));
  const enums = await query(
    `SELECT t.typname AS name, array_agg(e.enumlabel ORDER BY e.enumsortorder) AS labels FROM pg_type t ` +
    `JOIN pg_enum e ON e.enumtypid = t.oid JOIN pg_namespace n ON n.oid = t.typnamespace ` +
    `WHERE n.nspname = 'public' GROUP BY t.typname ORDER BY t.typname`);
  const funcs = await query(
    `SELECT p.proname AS name, pg_get_function_arguments(p.oid) AS args, pg_get_function_result(p.oid) AS result ` +
    `FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace ` +
    `WHERE n.nspname = 'public' AND p.prokind = 'f' ORDER BY p.proname`);
  const out = [];
  out.push(`// Generated by FrancoBase GET /meta/types from PostgREST OpenAPI + pg_catalog.`);
  out.push(`// Regenerate after schema changes: francobase types. Do not hand-edit.`);
  out.push(`export type Json = string | number | boolean | null | { [key: string]: Json | undefined } | Json[];`);
  out.push(``);
  out.push(`export interface Database {`);
  out.push(`  public: {`);
  out.push(`    Tables: {`);
  for (const [name, def] of Object.entries(defs)) {
    if (views.has(name)) continue; // views get their own section below
    const props = def.properties || {};
    const required = new Set(def.required || []);
    const row = Object.entries(props).map(([col, p]) => `        ${col}: ${openApiPropToTs(p)};`).join("\n");
    const ins = Object.entries(props).map(([col, p]) => `        ${col}${required.has(col) ? "" : "?"}: ${openApiPropToTs(p)};`).join("\n");
    const upd = Object.entries(props).map(([col, p]) => `        ${col}?: ${openApiPropToTs(p)};`).join("\n");
    out.push(`      ${name}: {`);
    out.push(`        Row: {\n${row}\n        };`);
    out.push(`        Insert: {\n${ins}\n        };`);
    out.push(`        Update: {\n${upd}\n        };`);
    out.push(`        Relationships: [];`);
    out.push(`      };`);
  }
  out.push(`    };`);
  out.push(`    Views: {`);
  for (const [name, def] of Object.entries(defs)) {
    if (!views.has(name)) continue;
    const props = def.properties || {};
    const row = Object.entries(props).map(([col, p]) => `        ${col}: ${openApiPropToTs(p)};`).join("\n");
    out.push(`      ${name}: {`);
    out.push(`        Row: {\n${row}\n        };`);
    out.push(`        Relationships: [];`);
    out.push(`      };`);
  }
  out.push(`    };`);
  out.push(`    Functions: {`);
  // Functions = ONLY what PostgREST actually exposes as RPC (OpenAPI
  // /rpc/* paths). Dumping every public-schema function pulled in
  // hundreds of pgvector/citext/system functions with duplicate arg
  // names and SETOF record/text returns — 231 `deno check` errors
  // (2026-12-04). The callable surface is the honest list.
  const rpcNames = Object.keys((openapi && openapi.paths) || {})
    .filter((p) => p.startsWith("/rpc/"))
    .map((p) => p.slice(5))
    .sort();
  const tableNames = new Set(Object.keys(defs).filter((n) => !views.has(n)));
  for (const rpcName of rpcNames) {
    const f = funcs.find((x) => x.name === rpcName) || { name: rpcName, args: "", result: "" };
    const argList = String(f.args || "").split(",").map((a) => a.trim()).filter(Boolean);
    const args = argList.map((a, i) => {
      const parts = a.trim().split(/\s+/);
      // Positional names: pg_get_function_arguments returns bare TYPE
      // names for unnamed args (e.g. "integer[]"), which are not valid
      // identifiers and duplicate when a function takes two of one type.
      const ty = parts.length > 1 ? parts.slice(1).join(" ") : parts[0];
      return `arg${i}: ${pgTypeToTs(ty)}`;
    }).join("; ");
    const res = String(f.result || "");
    let ret = "unknown";
    const setof = res.match(/^SETOF\s+(\w+)$/i);
    if (setof) {
      ret = tableNames.has(setof[1])
        ? `Database["public"]["Tables"]["${setof[1]}"]["Row"][]`
        : `Record<string, unknown>[]`;
    } else if (/^TABLE\(/i.test(res)) ret = "Record<string, unknown>[]";
    else ret = pgTypeToTs(res);
    out.push(`      ${f.name}: {`);
    out.push(`        Args: { ${args} };`);
    out.push(`        Returns: ${ret};`);
    out.push(`      };`);
  }
  out.push(`    };`);
  out.push(`    Enums: {`);
  for (const e of enums) {
    const labels = (e.labels || []).map((l) => `"${String(l).replace(/"/g, '\\"')}"`).join(" | ");
    out.push(`      ${e.name}: ${labels || "string"};`);
  }
  out.push(`    };`);
  out.push(`    CompositeTypes: { [_ in never]: never };`);
  out.push(`  };`);
  out.push(`}`);
  out.push(``);
  return out.join("\n");
}

// ---------- module registry ----------
function enabledModules() {
  const out = [];
  for (const [name, m] of Object.entries(CONFIG.modules || {})) {
    if (m.enabled) out.push({ name, ...m });
  }
  return out;
}
function tcpUp(port, timeoutMs = 1000) {
  return new Promise((resolve) => {
    const s = net.connect(port, "127.0.0.1");
    const done = (v) => { try { s.destroy(); } catch {} resolve(v); };
    s.setTimeout(timeoutMs, () => done(false));
    s.on("connect", () => done(true));
    s.on("error", () => done(false));
  });
}

// Health probes are cached/coalesced for 2s. The 2026-12-23 k6 scale
// proof showed per-request TCP probes to every module timing out under
// load (p95 ~1s, false degraded responses) even though modules were up.
// A short cache keeps monitor semantics while removing probe fan-out
// from the hot path; concurrent health checks share one probe round.
let healthProbeCache = { expiresAt: 0, promise: null };
function healthModules() {
  const now = Date.now();
  if (healthProbeCache.promise && healthProbeCache.expiresAt > now) {
    return healthProbeCache.promise;
  }
  const promise = (async () => {
    const mods = [];
    for (const m of enabledModules()) {
      const ports = Object.values(m.routes || {}).map((s) => (typeof s === "number" ? s : s.port));
      const ups = await Promise.all(ports.map((p) => tcpUp(Number(p))));
      mods.push({ name: m.name, enabled: true, up: ups.every(Boolean) });
    }
    return mods;
  })();
  healthProbeCache = { expiresAt: now + 2000, promise };
  return promise;
}

// Helpers passed to parity libs. env: .env file values overlaid with
// FB_*/PGSSLMODE process env (Render injects secrets via process env).
function libHelpers() {
  const env = { ...ENV };
  for (const [k, v] of Object.entries(process.env)) {
    if (k.startsWith("FB_") || k === "PGSSLMODE") env[k] = v;
  }
  return { send, readJson, readBody, bearer, requireAuth, db, jwt, env, version: CONFIG.version };
}
const HELPERS = libHelpers();

// ---------- server ----------
const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, "http://127.0.0.1");
    const parts = url.pathname.split("/").filter(Boolean);
    if (req.method === "OPTIONS") return send(res, 200, { ok: true });
    // Gateway rate limit (loopback exempt — health checks run locally).
    if (globalRateLimited(req)) {
      res.setHeader("retry-after", "60");
      return send(res, 429, { ok: false, error: "too many requests, try again later" });
    }
    if (url.pathname === "/" && req.method === "GET") {
      const mods = enabledModules().map((m) => `<li><b>${m.name}</b> — ${m.description || ""} (v${m.version || "?"})</li>`).join("");
      return send(res, 200, `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>FrancoBase — Free Self-Hosted Supabase Alternative</title><meta name="description" content="FrancoBase: lean self-hosted backend-as-a-service. PostgreSQL, PostgREST REST API, auth with MFA, storage with signed URLs, realtime WebSockets, pgvector semantic search. $0, no card, no idle pausing."><link rel="canonical" href="https://wantprompt.com/francobase.html"><meta property="og:title" content="FrancoBase — Free Self-Hosted Supabase Alternative"><meta property="og:description" content="Postgres, REST, auth, storage, realtime, vector search — self-hosted and free."><meta property="og:url" content="https://wantprompt.com/francobase.html"></head><body><h1>FrancoBase</h1><p>Lean self-hosted backend-as-a-service — a free Supabase alternative: PostgreSQL, REST API, auth, storage, realtime, and vector search. <a href="https://wantprompt.com/francobase.html">Learn more</a>.</p><p> <a href="/dashboard">dashboard</a> · <a href="/health">health</a> · <a href="/utility/capabilities">capabilities</a> · <a href="/rest/">REST</a> · <a href="/functions/relay/?action=health">relay health</a></p><ul>${mods}</ul></body></html>`);
    }
    /* Read-only demo session: mint a short-lived anon JWT (RLS-bound,
       same powers as the public anon key) so evaluators can browse the
       dashboard without pasting a key. Disable with FB_DEMO=0. */
    if (url.pathname === "/demo/session" && req.method === "GET") {
      if (process.env.FB_DEMO === "0")
        return send(res, 404, { ok: false, error: "demo disabled" });
      const key = jwt.sign({ role: "anon", demo: true }, JWT_SECRET, 3600);
      return send(res, 200, { ok: true, key, role: "anon", expires_in: 3600 });
    }
    const DISCOVERY_FILES = { "/agent.json": "agent.json", "/llms.txt": "llms.txt", "/.well-known/agent.json": "agent.json" };
    if (Object.prototype.hasOwnProperty.call(DISCOVERY_FILES, url.pathname) && (req.method === "GET" || req.method === "HEAD")) {
      const filename = DISCOVERY_FILES[url.pathname];
      let body;
      try { body = fs.readFileSync(path.join(FB, filename)); }
      catch (e) {
        if (req.method === "HEAD") { res.writeHead(404, { "content-type": "application/json", ...utilityLib.corsHeaders(req, corsEnv()) }); return res.end(); }
        return send(res, 404, { ok: false, error: "not found" });
      }
      const ct = filename.endsWith(".json") ? "application/json" : "text/plain; charset=utf-8";
      const etag = '"' + crypto.createHash("sha256").update(body).digest("hex").slice(0, 32) + '"';
      const cors = utilityLib.corsHeaders(req, corsEnv());
      const inm = String(req.headers["if-none-match"] || "").split(",").map((s) => s.trim().replace(/^W\//, ""));
      if (inm.includes("*") || inm.includes(etag)) {
        res.writeHead(304, { etag, "cache-control": "public, max-age=300", ...cors });
        return res.end();
      }
      const headers = { "content-type": ct, "content-length": body.length, "cache-control": "public, max-age=300", etag, ...cors };
      res.writeHead(200, headers);
      if (req.method === "HEAD") return res.end();
      return res.end(body);
    }
    if (url.pathname === "/health" && req.method === "GET") {
      const mods = await healthModules();
      // ok must reflect module state (it was hardcoded true). Status stays
      // 200 so a dead optional module cannot restart-loop the container on
      // Render; monitors must alert on ok:false / degraded:true.
      const allUp = mods.every((m) => m.up);
      return send(res, 200, { ok: allUp, degraded: !allUp, service: "francobase-core", version: CONFIG.version || "1.8.0", modules: mods, time: new Date().toISOString() });
    }
    // Public anon key (2026-12-08): the anon key is publishable by design
    // (RLS-gated, safe to bake into client HTML — Supabase ships it the
    // same way). Hosted keys are minted at boot from FB_JWT_SECRET, so
    // clients fetch the current one here instead of hardcoding a stale
    // copy. NEVER expose service_role or FB_JWT_SECRET on this route.
    if (url.pathname === "/public/anon-key" && req.method === "GET") {
      const anonKey = process.env.FB_ANON_KEY;
      if (!anonKey) return send(res, 503, { ok: false, error: "anon key not available" });
      return send(res, 200, { ok: true, url: "https://francobase-render.onrender.com", anonKey });
    }
    // Schema/route disclosure: /modules and /meta/types were public.
    // Loopback (local CLI) or service_role only.
    const isLoopback = ["127.0.0.1", "::1", "::ffff:127.0.0.1"].includes(req.socket.remoteAddress || "");
    if (url.pathname === "/modules" && req.method === "GET") {
      if (!isLoopback) {
        try { requireAuth(req, ["service_role"]); }
        catch (e) { return send(res, e.status || 401, { ok: false, error: e.message }); }
      }
      return send(res, 200, { ok: true, modules: enabledModules() });
    }
    if (url.pathname === "/meta/types" && req.method === "GET") {
      if (!isLoopback) {
        try { requireAuth(req, ["service_role"]); }
        catch (e) { return send(res, e.status || 401, { ok: false, error: e.message }); }
      }
      try {
        const ts = await metaTypes();
        res.writeHead(200, { "content-type": "text/plain; charset=utf-8", ...utilityLib.corsHeaders(req, corsEnv()) });
        return res.end(ts);
      } catch (e) { return send(res, 502, { ok: false, error: "type generation failed: " + e.message }); }
    }
    // RLS simulator (2026-12-04): run a test SELECT as a given user UUID +
    // role inside a ROLLED-BACK transaction — permissions verified without
    // touching real data. Service role only (it can impersonate anyone).
    if (url.pathname === "/admin/rls-simulate" && req.method === "POST") {
      try { requireAuth(req, ["service_role"]); }
      catch (e) { return send(res, e.status || 401, { ok: false, error: e.message }); }
      let body;
      try { body = await readJson(req); } catch { return send(res, 400, { ok: false, error: "bad json" }); }
      const role = String(body.role || "");
      const sub = String(body.sub || "");
      const email = body.email ? String(body.email) : undefined;
      const q = String(body.query || "");
      if (!role || !sub || !q) return send(res, 400, { ok: false, error: "role, sub and query are required" });
      try {
        const rows = await queryAsRollback(role, { sub, email, role }, q);
        return send(res, 200, { ok: true, role, sub, rows, note: "ran inside a rolled-back transaction — no data was changed" });
      } catch (e) { return send(res, 400, { ok: false, error: e.message }); }
    }
    if ((parts[0] === "admin" && parts[1] === "branches") ||
        (parts[0] === "auth" && parts[1] === "v1" &&
         ((parts[2] === "otp" && parts[3] === "phone") ||
          (parts[2] === "verify" && parts[3] === "phone")))) {
      if (await branchesPhoneLib.handle(req, res, parts, url, HELPERS)) return;
      return send(res, 404, { ok: false, error: "not found" });
    }
    if (parts[0] === "auth" && parts[1] === "v1" && parts[2] === "passkey") {
      if (await passkeyLib.handle(req, res, parts, url, HELPERS)) return;
      return send(res, 404, { ok: false, error: "not found" });
    }
    if (parts[0] === "auth") {
      if (await authLib.handle(req, res, parts, url, HELPERS)) return;
      return send(res, 404, { ok: false, error: "unknown auth route" });
    }
    // Storage-plus MUST dispatch before generic storage: the generic
    // block 404s every /storage/* path it does not own, which shadowed
    // render/TUS/S3 entirely (advertised since v1.4, dead through the
    // gateway until 2026-12-29). Guarded by lib/route-order.test.js.
    if (parts[0] === "storage" && parts[1] === "v1" &&
        (parts[2] === "render" || parts[2] === "s3" ||
         (parts[2] === "upload" && parts[3] === "resumable"))) {
      if (await storagePlusLib.handle(req, res, parts, url, HELPERS)) return;
      return send(res, 404, { ok: false, error: "not found" });
    }
    if (parts[0] === "storage") {
      if (await storageLib.handle(req, res, parts, url, HELPERS)) return;
      return send(res, 404, { ok: false, error: "unknown storage route" });
    }
    // Utility pack (2026-12-23): capabilities/OpenAPI discovery, doctor,
    // backup status, CSV import/export, vector bulk delete.
    if (parts[0] === "utility" ||
        (parts[0] === "admin" && ["doctor", "backup", "csv"].includes(parts[1])) ||
        (parts[0] === "vectors" && parts[1] === "delete")) {
      if (await utilityLib.handle(req, res, parts, url, HELPERS)) return;
      return send(res, 404, { ok: false, error: "not found" });
    }
    // Admin API + vector search (2026-12-06). /admin/rls-simulate above
    // stays in core; adminLib returns false for it.
    if (parts[0] === "vectors" ||
        (parts[0] === "admin" && !["functions", "templates", "cost", "branches"].includes(parts[1]))) {
      if (await adminLib.handle(req, res, parts, url, HELPERS)) return;
      return send(res, 404, { ok: false, error: "not found" });
    }
    if ((parts[0] === "functions" && parts[1] === "v1") ||
        (parts[0] === "admin" && parts[1] === "functions")) {
      if (await functionsLib.handle(req, res, parts, url, HELPERS)) return;
      return send(res, 404, { ok: false, error: "not found" });
    }
    if (parts[0] === "admin" && (parts[1] === "templates" || parts[1] === "cost")) {
      if (await templatesLib.handle(req, res, parts, url, HELPERS)) return;
      return send(res, 404, { ok: false, error: "not found" });
    }
    if (parts[0] === "graphql") {
      if (await graphqlLib.handle(req, res, parts, url, HELPERS)) return;
      return send(res, 404, { ok: false, error: "not found" });
    }
    if (parts[0] === "ai") {
      if (await aiLib.handle(req, res, parts, url, HELPERS)) return;
      return send(res, 404, { ok: false, error: "not found" });
    }
    if (url.pathname === "/dashboard" && req.method === "GET") {
      try {
        const html = fs.readFileSync(path.join(__dirname, "dashboard.html"), "utf8");
        res.writeHead(200, { "content-type": "text/html; charset=utf-8", ...utilityLib.corsHeaders(req, corsEnv()) });
        return res.end(html);
      } catch { return send(res, 404, { ok: false, error: "dashboard not installed" }); }
    }
    // Supabase gateway behavior: supabase-js appends /rest/v1 to SUPABASE_URL,
    // so the core maps /rest/v1/* -> PostgREST root (real Supabase does the
    // same via its Kong gateway). /rest/* is the direct PostgREST path.
    // Idempotency (2026-12-04): mutating REST requests with an
    // Idempotency-Key header are cached per user (see handleIdempotentRest).
    if (parts[0] === "rest") {
      const strip = parts[1] === "v1" ? "/rest/v1" : "/rest";
      const idemKey = req.headers["idempotency-key"];
      if (idemKey && String(idemKey).length > 255) {
        return send(res, 400, { ok: false, error: "Idempotency-Key too long (max 255)" });
      }
      if (idemKey && ["POST", "PUT", "PATCH", "DELETE"].includes(req.method)) {
        return handleIdempotentRest(req, res, strip, String(idemKey));
      }
        /* OpenAPI root: buffer + rewrite so the public spec never leaks
           the internal PostgREST host or stats views. */
        if (req.method === "GET" && ["/rest", "/rest/", "/rest/v1", "/rest/v1/"].includes(url.pathname)) {
          const up = http.request(
            { host: "127.0.0.1", port: PGRST_PORT, method: "GET", path: "/",
              headers: { ...req.headers, host: `127.0.0.1:${PGRST_PORT}` }, timeout: 30000 },
            (upRes) => {
              const chunks = [];
              upRes.on("data", (c) => chunks.push(c));
              upRes.on("end", () => {
                let body = Buffer.concat(chunks);
                try {
                  const spec = JSON.parse(body.toString("utf8"));
                  spec.host = req.headers.host || spec.host;
                  spec.schemes = [String(req.headers["x-forwarded-proto"] || "http").split(",")[0].trim()];
                  for (const k of Object.keys(spec.paths || {}))
                    if (k.includes("pg_stat_statements")) delete spec.paths[k];
                  for (const k of Object.keys(spec.definitions || {}))
                    if (k.includes("pg_stat_statements")) delete spec.definitions[k];
                  for (const k of Object.keys(spec.parameters || {}))
                    if (k.includes("pg_stat_statements")) delete spec.parameters[k];
                  body = Buffer.from(JSON.stringify(spec));
                } catch {}
                res.writeHead(upRes.statusCode || 502, {
                  "content-type": upRes.headers["content-type"] || "application/json",
                  ...utilityLib.corsHeaders(req, corsEnv()),
                  "access-control-allow-headers": "*",
                  "access-control-allow-methods": "GET, POST, PUT, DELETE, OPTIONS",
                });
                res.end(body);
              });
            });
          up.on("error", () => { if (!res.headersSent) send(res, 502, { ok: false, error: "upstream unavailable" }); });
          up.end();
          return;
        }
      return proxy(req, res, PGRST_PORT, strip);
    }
    // Module routes, longest prefix first. Route values are either a port
    // number (prefix stripped) or {port, stripPrefix} (relay: keep prefix,
    // because its root path "/" serves the HTML landing page).
    // 2026-12-04 (modules public by default — stress-test finding):
    // a module is auth-required UNLESS its manifest says auth:"public".
    // Relay + realtime are explicitly public (relay has its own key auth
    // and anonymous health; realtime authenticates per-subscription in
    // the module). New modules scaffold with auth:"required".
    const mods = enabledModules().sort((a, b) => {
      const la = Math.max(...Object.keys(a.routes || {}).map((k) => k.length), 0);
      const lb = Math.max(...Object.keys(b.routes || {}).map((k) => k.length), 0);
      return lb - la;
    });
    for (const m of mods) {
      for (const [prefix, spec] of Object.entries(m.routes || {})) {
        if (url.pathname === prefix || url.pathname.startsWith(prefix + "/")) {
          if (m.auth !== "public") {
            try { requireAuth(req); }
            catch (e) { return send(res, e.status || 401, { ok: false, error: e.message }); }
          }
          const port = typeof spec === "number" ? spec : Number(spec.port);
          const strip = typeof spec === "number" ? true : spec.stripPrefix !== false;
          // Modules get 240s: relay redteam takes 70-120s and 504'd
          // behind the 60s default. /rest keeps 60s.
          return proxy(req, res, port, strip ? prefix : "", 240000);
        }
      }
    }
    return send(res, 404, { ok: false, error: "not found" });
  } catch (e) {
    const status = e.status || 500;
    if (status >= 500) console.error("core error:", e && e.stack || e);
    if (!res.headersSent) {
      send(res, status, { ok: false, error: status >= 500 ? "internal error" : (e.message || "error") });
    } else { try { res.destroy(); } catch {} }
  }
});

// ---------- WebSocket upgrade forwarding ----------
// Realtime (and future modules) serve WebSockets on their own port; the
// core forwards the upgrade handshake. Auth-required modules need a valid
// JWT (Authorization header or ?token= — WS clients often can't set
// headers). Public modules (relay, realtime) forward without a core check;
// realtime authenticates each subscription inside the module.
server.on("upgrade", (req, socket, head) => {
  try {
    const url = new URL(req.url, "http://127.0.0.1");
    const mods = enabledModules().sort((a, b) => {
      const la = Math.max(...Object.keys(a.routes || {}).map((k) => k.length), 0);
      const lb = Math.max(...Object.keys(b.routes || {}).map((k) => k.length), 0);
      return lb - la;
    });
    for (const m of mods) {
      for (const [prefix, spec] of Object.entries(m.routes || {})) {
        if (url.pathname === prefix || url.pathname.startsWith(prefix + "/")) {
          if (m.auth !== "public") {
            const tok = bearer(req) || url.searchParams.get("token");
            let ok = false;
            if (tok) { try { jwt.verify(tok, JWT_SECRET); ok = true; } catch {} }
            if (!ok) { socket.write("HTTP/1.1 401 Unauthorized\r\n\r\n"); socket.destroy(); return; }
          }
          const port = typeof spec === "number" ? spec : Number(spec.port);
          const strip = typeof spec === "number" ? true : spec.stripPrefix !== false;
          const targetPath = strip && url.pathname.startsWith(prefix)
            ? (url.pathname.slice(prefix.length) || "/") + (url.search || "")
            : req.url;
          const headers = { ...req.headers, host: `127.0.0.1:${port}` };
          const up = net.connect(port, "127.0.0.1", () => {
            let out = `${req.method} ${targetPath} HTTP/1.1\r\n`;
            for (const [k, v] of Object.entries(headers)) out += `${k}: ${Array.isArray(v) ? v.join(", ") : v}\r\n`;
            out += "\r\n";
            up.write(out);
            if (head && head.length) up.write(head);
            socket.pipe(up);
            up.pipe(socket);
          });
          up.on("error", () => { try { socket.destroy(); } catch {} });
          socket.on("error", () => { try { up.destroy(); } catch {} });
          return;
        }
      }
    }
    socket.write("HTTP/1.1 404 Not Found\r\n\r\n");
    socket.destroy();
  } catch { try { socket.destroy(); } catch {} }
});

server.headersTimeout = 30000;
server.requestTimeout = 300000; // module proxy allows 240s upstream
server.keepAliveTimeout = 10000;
for (const sig of ["SIGTERM", "SIGINT"]) {
  process.on(sig, () => { server.close(() => process.exit(0)); setTimeout(() => process.exit(0), 10000).unref(); });
}
server.listen(CORE_PORT, process.env.FB_CORE_HOST || "127.0.0.1", () => {
  console.log(`francobase-core listening on ${process.env.FB_CORE_HOST || "127.0.0.1"}:${CORE_PORT} modules=[${enabledModules().map((m) => m.name).join(",")}]`);
  pruneRefreshTokens();
  setInterval(pruneRefreshTokens, 3600 * 1000);
});
