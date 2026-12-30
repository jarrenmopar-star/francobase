// FrancoBase utility pack (2026-12-23, v1.7.0).
//   GET  /utility/capabilities   public feature/provider discovery (no secrets)
//   GET  /utility/openapi.json   OpenAPI 3.1 for FrancoBase-specific routes
//   GET  /admin/doctor           service_role diagnostics + warnings
//   GET  /admin/backup/status    service_role local-backup freshness
//   GET  /admin/backup/verify    service_role backup integrity: PGDMP
//                                header, SHA-256 vs sidecar, counts
//                                manifest validity/pairing, pg_restore TOC
//   POST /admin/csv/export       service_role table -> CSV (formula-safe)
//   POST /admin/csv/import       service_role CSV -> table (insert/upsert/dry-run)
//   POST /vectors/delete         service_role bulk vector-doc delete
// Every mutating/admin route is service_role only. CSV import is a single
// INSERT statement, so a bad row rejects the whole batch (no partial load).
"use strict";
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { execFile } = require("child_process");

const IDENT = /^[a-z_][a-z0-9_]*$/;
const CSV_ROW_CAP = 1000;
const CSV_EXPORT_CAP = 10000;

function isPlainObject(v) {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}
function clampLimit(raw, def, max) {
  const n = Number(raw);
  if (!Number.isFinite(n) || n <= 0) return def;
  return Math.min(Math.floor(n), max);
}

// ---------- CSV (RFC 4180 subset, strict) ----------
function parseCsv(text) {
  const bad = (m) => Object.assign(new Error(m), { status: 400 });
  if (typeof text !== "string" || !text.length) throw bad("csv text is required");
  if (text.length > 1024 * 1024) throw bad("csv too large (max 1MB per import)");
  const rows = [];
  let row = [], field = "", inQuotes = false;
  const src = text.replace(/^\uFEFF/, "");
  for (let i = 0; i < src.length; i++) {
    const c = src[i];
    if (inQuotes) {
      if (c === '"') {
        if (src[i + 1] === '"') { field += '"'; i++; }
        else inQuotes = false;
      } else field += c;
    } else if (c === '"' && field === "") {
      inQuotes = true;
    } else if (c === ",") {
      row.push(field); field = "";
    } else if (c === "\n" || c === "\r") {
      if (c === "\r" && src[i + 1] === "\n") i++;
      row.push(field); field = "";
      rows.push(row); row = [];
    } else field += c;
  }
  if (inQuotes) throw bad("unterminated quoted field in csv");
  if (field !== "" || row.length) { row.push(field); rows.push(row); }
  // Drop fully-empty trailing rows (final newline already handled above).
  while (rows.length && rows[rows.length - 1].every((v) => v === "")) rows.pop();
  if (!rows.length) throw bad("csv has no header row");
  const header = rows[0].map((h) => h.trim());
  if (header.some((h) => !IDENT.test(h))) {
    throw bad("csv header names must be lowercase identifiers: " + header.join(","));
  }
  if (new Set(header).size !== header.length) throw bad("csv header has duplicate columns");
  const data = rows.slice(1);
  if (data.length > CSV_ROW_CAP) throw bad(`csv has ${data.length} rows, max ${CSV_ROW_CAP} per import`);
  for (let i = 0; i < data.length; i++) {
    if (data[i].length !== header.length) {
      throw bad(`csv row ${i + 2} has ${data[i].length} fields, expected ${header.length}`);
    }
  }
  return { header, rows: data };
}
function csvCell(v, raw) {
  if (v === null || v === undefined) return "";
  let s = typeof v === "object" ? JSON.stringify(v) : String(v);
  // Spreadsheet formula injection: a cell starting = + - @ (or tab/CR then
  // one of those) executes when opened in Excel/Sheets. Neutralize by
  // default; raw:true opts out for byte-exact round-trips.
  if (!raw && /^[\t\r]*[=+\-@]/.test(s)) s = "'" + s;
  return /[",\n\r]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
}
function toCsv(columns, rows, raw) {
  const lines = [columns.join(",")];
  for (const r of rows) lines.push(columns.map((c) => csvCell(r[c], raw)).join(","));
  return lines.join("\r\n") + "\r\n";
}

// ---------- CORS allowlist (shared with server.js via env) ----------
// FB_CORS_ORIGINS unset/empty/"*" = permissive (back-compat, doctor warns).
// Set to a comma list to reflect only those origins. Exact match only —
// no wildcard subdomains, so a lookalike origin never slips through.
function corsOrigin(req, env) {
  const configured = String((env && env.FB_CORS_ORIGINS) || "").trim();
  if (!configured || configured === "*") return "*";
  const origin = req && req.headers && req.headers.origin;
  if (!origin) return null;
  // Operators paste origins with a trailing slash; browsers never send
  // one. Normalize the config side only — the request Origin must still
  // match exactly, so lookalikes (app.example.com.evil.test) stay denied.
  const allowed = configured.split(",")
    .map((s) => s.trim().replace(/\/+$/, "")).filter(Boolean);
  return allowed.includes(origin) ? origin : null;
}
function corsHeaders(req, env) {
  const origin = corsOrigin(req, env);
  const configured = String((env && env.FB_CORS_ORIGINS) || "").trim();
  const h = {
    "access-control-allow-headers": "*",
    "access-control-allow-methods": "GET, POST, PUT, PATCH, DELETE, OPTIONS",
    // Browser TUS/S3 clients cannot read Location/Upload-Offset/ETag
    // cross-origin unless exposed; without this resumable uploads and
    // conditional requests silently break from a frontend origin.
    "access-control-expose-headers":
      "Location, Upload-Offset, Upload-Length, Tus-Resumable, Tus-Version, Tus-Extension, ETag, Content-Length, Content-Range",
    "access-control-max-age": "600",
  };
  if (origin) h["access-control-allow-origin"] = origin;
  // Whenever an allowlist is configured the response varies by Origin —
  // including denied/no-Origin responses. Omitting Vary there lets a
  // shared cache replay one origin's ACAO (or its absence) to another.
  if (configured && configured !== "*") h.vary = "Origin";
  return h;
}

function capabilities(env, version) {
  const has = (k) => !!(env && env[k]);
  return {
    ok: true,
    service: "francobase",
    version: version || "unknown",
    discovery: {
      capabilities: "/utility/capabilities",
      openapi: "/utility/openapi.json",
      health: "/health",
      dashboard: "/dashboard",
      rest_openapi: "/rest/v1/",
    },
    features: {
      rest_postgrest: true,
      auth_email_password: true,
      auth_anonymous: true,
      auth_mfa_totp: true,
      auth_magic_link_otp: true,
      auth_passkeys: true,
      oauth: {
        google: has("FB_GOOGLE_CLIENT_ID"),
        github: has("FB_GITHUB_CLIENT_ID"),
        discord: has("FB_DISCORD_CLIENT_ID"),
      },
      phone_otp_sending: has("FB_SMS_WEBHOOK_URL") || has("FB_TWILIO_ACCOUNT_SID"),
      storage_signed_urls: true,
      storage_image_transforms: true,
      storage_resumable_tus: true,
      storage_s3: has("FB_S3_ACCESS_KEY"),
      realtime_websocket: true,
      realtime_phoenix_protocol: false,
      graphql: true,
      graphql_fragments_directives: false,
      edge_functions_deno: true,
      vectors_pgvector: true,
      embedding_provider: has("FB_EMBEDDING_URL"),
      ai_rag_chat_byok: true,
      ai_mcp: true,
      templates: true,
      csv_import_export: true,
      doctor_diagnostics: true,
      backup_verify: true,
      database_branching: has("FB_NEON_API_KEY") && has("FB_NEON_PROJECT_ID"),
      managed_pitr: false,
      read_replicas: false,
    },
    security: {
      cors: String((env && env.FB_CORS_ORIGINS) || "").trim() &&
        String(env.FB_CORS_ORIGINS).trim() !== "*" ? "allowlist" : "permissive",
      demo_session: !(env && env.FB_DEMO === "0"),
      bucket_metadata: "public buckets listed; private buckets owner/service_role only",
    },
    limits: {
      csv_import_rows: CSV_ROW_CAP,
      csv_export_rows: CSV_EXPORT_CAP,
      request_body_bytes: 50 * 1024 * 1024,
    },
  };
}

function openApi(version) {
  const svc = [{ bearerAuth: [] }];
  const op = (summary, extra) => ({ summary, security: svc, responses: {
    200: { description: "OK" }, 400: { description: "Bad request" },
    401: { description: "Missing/invalid token" }, 403: { description: "service_role required" },
    ...(extra || {}),
  } });
  return {
    openapi: "3.1.0",
    info: { title: "FrancoBase utility API", version: version || "unknown",
      description: "FrancoBase-specific routes. Table CRUD lives under /rest/v1/ (see its OpenAPI). Admin routes need a service_role JWT." },
    paths: {
      "/health": { get: { summary: "Health + module state", responses: { 200: { description: "OK or degraded:true" } } } },
      "/utility/capabilities": { get: { summary: "Feature/provider discovery (no secrets)", responses: { 200: { description: "OK" } } } },
      "/utility/openapi.json": { get: { summary: "This document", responses: { 200: { description: "OK" } } } },
      "/admin/doctor": { get: op("Diagnostics: DB, RLS gaps, queues, storage, warnings") },
      "/admin/backup/status": { get: op("Local backup freshness + integrity problems (hosted: missing)") },
      "/admin/backup/verify": { get: op("Full backup verification: header, SHA-256 vs sidecar, manifest pairing, pg_restore TOC") },
      "/admin/csv/export": { post: op("Export a public table to CSV", { 404: { description: "Unknown table/column" } }) },
      "/admin/csv/import": { post: op("Import CSV into a public table (insert/upsert, dry_run supported)") },
      "/vectors/search": { post: op("Semantic vector search (authenticated or service_role)") },
      "/vectors/upsert": { post: op("Upsert a vector doc (queues embedding when no vector given)") },
      "/vectors/delete": { post: op("Bulk-delete vector docs by id or source_table+record_ids") },
      "/ai/chat": { post: op("RAG chat over your vectors (bring your own key)") },
      "/ai/mcp": { post: op("MCP JSON-RPC endpoint for agents") },
      "/graphql/v1": { post: op("GraphQL CRUD (pg_graphql-style collections)") },
    },
    components: { securitySchemes: { bearerAuth: { type: "http", scheme: "bearer", bearerFormat: "JWT" } } },
  };
}

// ---------- doctor ----------
async function doctor(db, env, version) {
  const warnings = [];
  const out = { ok: true, version: version || "unknown", time: new Date().toISOString() };
  const section = async (name, fn) => {
    try { out[name] = await fn(); }
    catch (e) { out[name] = { error: String(e.message || e).slice(0, 200) }; warnings.push(name + " check failed"); }
  };
  await section("database", async () => {
    const rows = await db.query(
      `SELECT current_database() AS name, pg_database_size(current_database()) AS bytes,
              current_setting('server_version') AS postgres_version,
              (SELECT count(*)::int FROM pg_stat_activity WHERE datname = current_database()) AS connections`);
    const ext = await db.query(`SELECT extname, extversion FROM pg_extension ORDER BY extname`);
    return { ...(rows[0] || {}), extensions: ext };
  });
  await section("tables", async () => {
    const rows = await db.query(
      `SELECT c.relname AS name, c.relrowsecurity AS rls_enabled,
              pg_total_relation_size(c.oid) AS bytes,
              COALESCE(s.n_live_tup, 0)::int AS approx_rows,
              (SELECT count(*)::int FROM pg_policies p
                WHERE p.schemaname = 'public' AND p.tablename = c.relname) AS policies
         FROM pg_class c
         JOIN pg_namespace n ON n.oid = c.relnamespace
         LEFT JOIN pg_stat_user_tables s ON s.relid = c.oid
        WHERE n.nspname = 'public' AND c.relkind = 'r'
        ORDER BY pg_total_relation_size(c.oid) DESC LIMIT 100`);
    for (const t of rows) {
      if (!t.rls_enabled) warnings.push(`public.${t.name} has RLS disabled`);
      else if (Number(t.policies) === 0) warnings.push(`public.${t.name} has RLS on but no policies (deny-all)`);
    }
    return rows;
  });
  await section("auth", async () => {
    const rows = await db.query(
      `SELECT count(*)::int AS users,
              count(*) FILTER (WHERE email_confirmed_at IS NOT NULL)::int AS confirmed
         FROM auth.users`);
    return rows[0] || {};
  });
  await section("storage", async () => {
    const rows = await db.query(
      `SELECT b.id, b.public, count(o.id)::int AS objects,
              COALESCE(sum(o.size), 0)::bigint AS bytes
         FROM storage.buckets b LEFT JOIN storage.objects o ON o.bucket = b.id
        GROUP BY b.id, b.public ORDER BY b.id`);
    return { buckets: rows };
  });
  await section("queues", async () => {
    const count = async (qualified, where) => {
      const reg = await db.query(`SELECT to_regclass(${db.lit(qualified)}) AS r`);
      if (!reg[0] || !reg[0].r) return null;
      const rows = await db.query(`SELECT count(*)::int AS n FROM ${qualified} ${where || ""}`);
      return rows[0] ? Number(rows[0].n) : 0;
    };
    const q = {
      mail_pending: await count("auth.mail_queue", "WHERE status = 'pending'"),
      vectors_pending: await count("vectors.pending", "WHERE status = 'pending'"),
      vectors_failed: await count("vectors.pending", "WHERE status = 'failed'"),
      jobs_queued: await count("jobs.queue", "WHERE status IN ('queued','pending')"),
    };
    for (const [k, v] of Object.entries(q)) {
      if (v !== null && v > 0) warnings.push(`${k} = ${v} (worker may be down or provider unconfigured)`);
    }
    return q;
  });
  await section("migrations", async () => {
    const reg = await db.query(`SELECT to_regclass('francobase.applied_migrations') AS r`);
    if (!reg[0] || !reg[0].r) return { applied: null };
    const rows = await db.query(
      `SELECT count(*)::int AS applied, max(file) AS latest FROM francobase.applied_migrations`);
    return rows[0] || {};
  });
  out.backup = backupStatus(env);
  if (out.backup.status === "stale") warnings.push("latest local backup is stale (>26h)");
  if (out.backup.status === "missing") warnings.push("no local backup found (hosted instances rely on the provider)");
  if (out.backup.status === "corrupt") warnings.push("latest local backup is CORRUPT (" + out.backup.problems.join(", ") + ") — it will not restore");
  if (out.backup.status === "degraded") warnings.push("latest local backup degraded (" + out.backup.problems.join(", ") + "); GET /admin/backup/verify for detail");
  const cors = String((env && env.FB_CORS_ORIGINS) || "").trim();
  if (!cors || cors === "*") warnings.push("CORS is permissive; set FB_CORS_ORIGINS to your frontend origins for production");
  if (!(env && env.FB_EMBEDDING_URL)) warnings.push("no embedding provider configured (text vector search returns 501)");
  if (env && env.FB_DEMO !== "0") warnings.push("demo session enabled (FB_DEMO=0 disables)");
  out.warnings = warnings;
  out.ok = !warnings.some((w) => w.includes("check failed"));
  return out;
}

// ---------- backup integrity ----------
// A backup you have never verified is a hope, not a backup. Status used to
// report any recent file named latest.dump as "fresh" — including a
// zero-byte truncation, a plain-SQL file pg_restore cannot read, a dump
// paired with another dump's counts manifest, and a manifest whose -1
// "table missing" sentinels were summed into total_rows. Status now does
// the cheap checks synchronously (header, manifest, pairing); verifyBackup
// adds the full SHA-256 and the pg_restore table-of-contents read.
const BACKUP_FRESH_HOURS = 26;
const MANIFEST_KEY = /^[A-Za-z0-9_.-]{1,128}$/;

function backupDir(env) {
  return (env && env.FB_BACKUP_DIR) || path.join(__dirname, "..", "..", "backups");
}
// pg_dump custom-format header: "PGDMP" + archive version (3 bytes) +
// int size + offset size + format byte (1 = custom). Anything else named
// .dump will not restore with pg_restore.
function dumpHeader(file) {
  const fd = fs.openSync(file, "r");
  try {
    const buf = Buffer.alloc(11);
    const n = fs.readSync(fd, buf, 0, 11, 0);
    if (n < 11 || buf.toString("latin1", 0, 5) !== "PGDMP") {
      return { ok: false, problem: "bad_magic" };
    }
    const format = buf[10];
    return { ok: format === 1, format,
      archive_version: `${buf[5]}.${buf[6]}.${buf[7]}`,
      problem: format === 1 ? null : "not_custom_format" };
  } finally { fs.closeSync(fd); }
}
function parseManifest(raw) {
  const out = { valid: false, tables: 0, total_rows: 0,
    missing_tables: [], invalid_entries: [] };
  if (typeof raw !== "string" || raw.length > 1024 * 1024) {
    out.invalid_entries.push("manifest_too_large");
    return out;
  }
  let m;
  try { m = JSON.parse(raw); } catch { out.invalid_entries.push("manifest_not_json"); return out; }
  if (!isPlainObject(m)) { out.invalid_entries.push("manifest_not_object"); return out; }
  const keys = Object.keys(m);
  if (keys.length > 10000) { out.invalid_entries.push("manifest_too_many_tables"); return out; }
  // JSON.parse silently keeps the last duplicate key; a hand-edited or
  // double-written manifest must not pass as authoritative.
  const occurrences = (raw.match(/"[^"\\]{1,128}"\s*:/g) || []).length;
  if (occurrences !== keys.length) out.invalid_entries.push("manifest_duplicate_keys");
  for (const k of keys) {
    const v = m[k];
    if (!MANIFEST_KEY.test(k)) { out.invalid_entries.push(k.slice(0, 64)); continue; }
    if (v === -1) { out.missing_tables.push(k); continue; } // backup script sentinel
    if (!Number.isInteger(v) || v < 0 || v > 1e12) { out.invalid_entries.push(k); continue; }
    out.tables += 1;
    out.total_rows += v;
  }
  out.valid = out.invalid_entries.length === 0;
  return out;
}
function backupStatus(env) {
  const dir = backupDir(env);
  const latest = path.join(dir, "latest.dump");
  let st;
  try { st = fs.statSync(latest); } catch {
    return { status: "missing", problems: ["no_dump"],
      note: "No local backups/latest.dump. Self-hosters: run bin/backup.sh on a schedule; hosted: provider backups/PITR are not managed by FrancoBase." };
  }
  const problems = [];
  const ageHours = (Date.now() - st.mtimeMs) / 3600000;
  if (st.size === 0) problems.push("empty_dump");
  if (ageHours < -5 / 60) problems.push("future_mtime");
  let header = null;
  if (st.size > 0) {
    try { header = dumpHeader(latest); if (!header.ok) problems.push(header.problem); }
    catch { problems.push("unreadable_dump"); }
  }
  let manifest = null;
  const manifestPath = path.join(dir, "latest.counts.json");
  try {
    const mst = fs.statSync(manifestPath);
    manifest = parseManifest(fs.readFileSync(manifestPath, "utf8"));
    if (!manifest.valid) problems.push("manifest_invalid");
    if (manifest.missing_tables.length) problems.push("manifest_missing_tables");
    // Counts are written seconds after the dump. A manifest an hour away
    // from the dump belongs to a different backup (e.g. counts write
    // failed and latest.counts.json still points at yesterday's dump).
    if (Math.abs(mst.mtimeMs - st.mtimeMs) > 3600000) problems.push("manifest_pairing_mismatch");
  } catch { problems.push("manifest_missing"); }
  const sidecar = fs.existsSync(path.join(dir, "latest.dump.sha256"));
  if (!sidecar) problems.push("sha256_sidecar_missing");
  const corrupt = problems.some((p) =>
    ["empty_dump", "bad_magic", "not_custom_format", "unreadable_dump"].includes(p));
  const status = corrupt ? "corrupt"
    : ageHours > BACKUP_FRESH_HOURS ? "stale"
    : problems.length ? "degraded" : "fresh";
  return { status, problems,
    latest_age_hours: Math.round(ageHours * 10) / 10,
    latest_bytes: st.size, header, manifest, sha256_sidecar: sidecar };
}
function sha256File(file, maxBytes) {
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash("sha256");
    let seen = 0;
    const rs = fs.createReadStream(file);
    rs.on("data", (chunk) => {
      seen += chunk.length;
      if (seen > maxBytes) { rs.destroy(); resolve(null); return; }
      hash.update(chunk);
    });
    rs.on("error", reject);
    rs.on("end", () => resolve(hash.digest("hex")));
  });
}
function pgRestoreToc(env, file) {
  return new Promise((resolve) => {
    const bin = (env && env.FB_PG_RESTORE) || "pg_restore";
    execFile(bin, ["--list", file],
      { timeout: 30000, maxBuffer: 16 * 1024 * 1024 },
      (err, stdout) => {
        if (err) {
          resolve({ checked: false,
            reason: err.code === "ENOENT" ? "pg_restore_not_installed" : "pg_restore_failed",
            entries: null });
          return;
        }
        const entries = stdout.split("\n").filter((l) => l && !l.startsWith(";")).length;
        resolve({ checked: true, reason: null, entries });
      });
  });
}
async function verifyBackup(env) {
  const dir = backupDir(env);
  const latest = path.join(dir, "latest.dump");
  const base = backupStatus(env);
  const checks = [];
  const check = (name, ok, detail) => checks.push({ name, ok, ...(detail ? { detail } : {}) });
  if (base.status === "missing") {
    return { ok: false, verdict: "missing", backup: base, checks };
  }
  check("header", !!(base.header && base.header.ok),
    base.header ? `archive ${base.header.archive_version}` : "no header");
  check("freshness", base.latest_age_hours <= BACKUP_FRESH_HOURS &&
    !base.problems.includes("future_mtime"), `${base.latest_age_hours}h old`);
  check("manifest", !!(base.manifest && base.manifest.valid &&
    !base.problems.includes("manifest_pairing_mismatch") &&
    !base.problems.includes("manifest_missing_tables")),
    base.manifest ? `${base.manifest.tables} tables, ${base.manifest.total_rows} rows` : "missing");
  // Full-content hash, capped so a huge dump cannot pin the gateway;
  // over the cap is reported honestly, never silently passed.
  const capRaw = Number(env && env.FB_BACKUP_VERIFY_MAX_BYTES);
  const cap = Number.isFinite(capRaw) && capRaw > 0
    ? Math.min(Math.max(Math.floor(capRaw), 1024 * 1024), 16 * 1024 * 1024 * 1024)
    : 1024 * 1024 * 1024;
  let digest = null;
  if (base.latest_bytes > cap) {
    check("sha256", false, `dump ${base.latest_bytes} bytes exceeds verify cap ${cap}; raise FB_BACKUP_VERIFY_MAX_BYTES`);
  } else {
    try { digest = await sha256File(latest, cap); } catch { digest = null; }
    let expected = null;
    try {
      const raw = fs.readFileSync(path.join(dir, "latest.dump.sha256"), "utf8");
      const m = raw.match(/\b[0-9a-f]{64}\b/i);
      expected = m ? m[0].toLowerCase() : null;
    } catch {}
    if (!digest) check("sha256", false, "could not hash dump");
    else if (!expected) check("sha256", false, "no sha256 sidecar (legacy backup; bin/backup.sh writes one)");
    else check("sha256", digest === expected,
      digest === expected ? "matches sidecar" : "MISMATCH vs sidecar — dump changed after backup");
  }
  const toc = base.header && base.header.ok
    ? await pgRestoreToc(env, latest)
    : { checked: false, reason: "bad_header", entries: null };
  check("pg_restore_toc", toc.checked && toc.entries > 0,
    toc.checked ? `${toc.entries} archive entries` : toc.reason);
  const shaCheck = checks.find((c) => c.name === "sha256");
  const corrupt = base.status === "corrupt" ||
    (shaCheck && /MISMATCH/.test(shaCheck.detail || "")) ||
    toc.reason === "pg_restore_failed";
  const verdict = corrupt ? "corrupt"
    : checks.every((c) => c.ok) ? "ok"
    : base.status === "stale" ? "stale" : "degraded";
  return { ok: verdict === "ok", verdict, sha256: digest, toc, backup: base, checks };
}

// ---------- CSV import/export ----------
async function tableColumns(db, table) {
  const rows = await db.query(
    `SELECT column_name, data_type, is_nullable, column_default
       FROM information_schema.columns
      WHERE table_schema = 'public' AND table_name = ${db.lit(table)}
      ORDER BY ordinal_position`);
  return rows;
}
async function csvExport(db, body) {
  const table = String(body.table || "");
  if (!IDENT.test(table)) throw Object.assign(new Error("table must be a lowercase identifier"), { status: 400 });
  const cols = await tableColumns(db, table);
  if (!cols.length) throw Object.assign(new Error("unknown public table: " + table), { status: 404 });
  const available = cols.map((c) => c.column_name);
  let columns = available;
  if (body.columns !== undefined) {
    if (!Array.isArray(body.columns) || !body.columns.length ||
        body.columns.some((c) => !available.includes(c))) {
      throw Object.assign(new Error("columns must be a non-empty subset of: " + available.join(",")), { status: 400 });
    }
    columns = body.columns;
  }
  const limit = clampLimit(body.limit, 1000, CSV_EXPORT_CAP);
  const offset = Math.max(0, Math.min(Math.floor(Number(body.offset) || 0), 1000000));
  let order = "";
  if (body.order_by !== undefined) {
    if (!available.includes(body.order_by)) {
      throw Object.assign(new Error("order_by must be a column of " + table), { status: 400 });
    }
    order = ` ORDER BY "${body.order_by}" ${body.desc ? "DESC" : "ASC"}`;
  }
  const rows = await db.query(
    `SELECT ${columns.map((c) => `"${c}"`).join(", ")} FROM public."${table}"${order} LIMIT ${limit} OFFSET ${offset}`);
  return { table, columns, rows: rows.length, csv: toCsv(columns, rows, body.raw === true) };
}
async function csvImport(db, body) {
  const table = String(body.table || "");
  if (!IDENT.test(table)) throw Object.assign(new Error("table must be a lowercase identifier"), { status: 400 });
  const { header, rows } = parseCsv(body.csv);
  const cols = await tableColumns(db, table);
  if (!cols.length) throw Object.assign(new Error("unknown public table: " + table), { status: 404 });
  const available = cols.map((c) => c.column_name);
  const unknown = header.filter((h) => !available.includes(h));
  if (unknown.length) {
    throw Object.assign(new Error("unknown columns for " + table + ": " + unknown.join(",") +
      " (available: " + available.join(",") + ")"), { status: 400 });
  }
  const mode = body.mode === undefined ? "insert" : String(body.mode);
  if (!["insert", "upsert"].includes(mode)) {
    throw Object.assign(new Error("mode must be insert or upsert"), { status: 400 });
  }
  let conflict = "";
  if (mode === "upsert") {
    const target = Array.isArray(body.conflict_target) ? body.conflict_target : [body.conflict_target];
    if (!target.length || target.some((c) => !header.includes(c))) {
      throw Object.assign(new Error("upsert needs conflict_target column(s) present in the csv header"), { status: 400 });
    }
    const updates = header.filter((h) => !target.includes(h));
    conflict = ` ON CONFLICT (${target.map((c) => `"${c}"`).join(", ")}) ` +
      (updates.length
        ? `DO UPDATE SET ${updates.map((c) => `"${c}" = EXCLUDED."${c}"`).join(", ")}`
        : "DO NOTHING");
  }
  if (!rows.length) return { table, mode, imported: 0, dry_run: body.dry_run === true };
  if (body.dry_run === true) return { table, mode, imported: 0, would_import: rows.length, dry_run: true };
  const emptyAsNull = body.empty_as_null !== false;
  const values = rows.map((r) =>
    "(" + r.map((v) => (v === "" && emptyAsNull ? "NULL" : db.lit(v))).join(", ") + ")").join(", ");
  try {
    const inserted = await db.queryReturning(
      `INSERT INTO public."${table}" (${header.map((c) => `"${c}"`).join(", ")}) VALUES ${values}${conflict} RETURNING 1 AS n`);
    return { table, mode, imported: inserted.length, dry_run: false };
  } catch (e) {
    throw Object.assign(new Error("import rejected, nothing written: " + String(e.message || e).slice(0, 300)), { status: 400 });
  }
}

async function vectorsDelete(db, body) {
  let where;
  if (Array.isArray(body.ids) && body.ids.length) {
    if (body.ids.length > 1000 || body.ids.some((id) => !/^\d{1,18}$/.test(String(id)))) {
      throw Object.assign(new Error("ids must be up to 1000 numeric vector-doc ids"), { status: 400 });
    }
    where = `id IN (${body.ids.map((id) => String(Number(id))).join(", ")})`;
  } else if (typeof body.source_table === "string" && Array.isArray(body.record_ids) && body.record_ids.length) {
    if (!/^[A-Za-z0-9_.-]{1,64}$/.test(body.source_table)) {
      throw Object.assign(new Error("invalid source_table"), { status: 400 });
    }
    if (body.record_ids.length > 1000 || body.record_ids.some((id) => String(id).length > 256)) {
      throw Object.assign(new Error("record_ids must be up to 1000 ids of max 256 chars"), { status: 400 });
    }
    where = `source_table = ${db.lit(body.source_table)} AND record_id IN (${body.record_ids.map((id) => db.lit(String(id))).join(", ")})`;
  } else {
    throw Object.assign(new Error("pass ids[] or source_table + record_ids[]"), { status: 400 });
  }
  const deleted = await db.queryReturning(`DELETE FROM vectors.docs WHERE ${where} RETURNING id`);
  if (typeof body.source_table === "string" && Array.isArray(body.record_ids)) {
    await db.exec(
      `DELETE FROM vectors.pending WHERE source_table = ${db.lit(body.source_table)} ` +
      `AND record_id IN (${body.record_ids.map((id) => db.lit(String(id))).join(", ")})`).catch(() => {});
  }
  return { deleted: deleted.length };
}

// ---------- handler ----------
async function handle(req, res, parts, url, helpers) {
  const { send, readJson, requireAuth, db } = helpers;
  const env = { ...(helpers.env || {}) };
  const version = helpers.version || env.FB_VERSION;
  const route = parts.join("/");
  const ours = route === "utility/capabilities" || route === "utility/openapi.json" ||
    route === "admin/doctor" || route === "admin/backup/status" || route === "admin/backup/verify" ||
    route === "admin/csv/export" || route === "admin/csv/import" ||
    route === "vectors/delete";
  if (!ours) return false;
  const fail = (status, error) => { send(res, status, { ok: false, error }); return true; };
  const authService = () => {
    try { return requireAuth(req, ["service_role"]); }
    catch (e) { send(res, e.status || 401, { ok: false, error: e.message }); return null; }
  };
  const body = async () => {
    try {
      const b = await readJson(req);
      if (!isPlainObject(b)) throw new Error("json object body required");
      return b;
    } catch (e) { send(res, e.status || 400, { ok: false, error: e.message || "bad json" }); return null; }
  };
  try {
    if (route === "utility/capabilities") {
      if (req.method !== "GET") return fail(405, "method not allowed");
      send(res, 200, capabilities(env, version));
      return true;
    }
    if (route === "utility/openapi.json") {
      if (req.method !== "GET") return fail(405, "method not allowed");
      send(res, 200, openApi(version));
      return true;
    }
    if (!authService()) return true;
    if (route === "admin/doctor") {
      if (req.method !== "GET") return fail(405, "method not allowed");
      send(res, 200, await doctor(db, env, version));
      return true;
    }
    if (route === "admin/backup/status") {
      if (req.method !== "GET") return fail(405, "method not allowed");
      send(res, 200, { ok: true, backup: backupStatus(env) });
      return true;
    }
    if (route === "admin/backup/verify") {
      if (req.method !== "GET") return fail(405, "method not allowed");
      send(res, 200, await verifyBackup(env));
      return true;
    }
    if (req.method !== "POST") return fail(405, "method not allowed");
    const b = await body(); if (!b) return true;
    if (route === "admin/csv/export") {
      const out = await csvExport(db, b);
      if (b.format === "csv") {
        res.writeHead(200, { "content-type": "text/csv; charset=utf-8",
          "content-disposition": `attachment; filename="${out.table}.csv"`,
          ...corsHeaders(req, env) });
        res.end(out.csv);
      } else {
        send(res, 200, { ok: true, ...out });
      }
      return true;
    }
    if (route === "admin/csv/import") {
      send(res, 200, { ok: true, ...(await csvImport(db, b)) });
      return true;
    }
    if (route === "vectors/delete") {
      send(res, 200, { ok: true, ...(await vectorsDelete(db, b)) });
      return true;
    }
    return fail(404, "not found");
  } catch (e) {
    return fail(e.status || 500, e.status ? e.message : "utility error: " + String(e.message || e).slice(0, 300));
  }
}

module.exports = { handle, parseCsv, toCsv, csvCell, corsOrigin, corsHeaders, capabilities, openApi, backupStatus, verifyBackup, parseManifest };
