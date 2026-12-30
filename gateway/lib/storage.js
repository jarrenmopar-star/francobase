// FrancoBase Storage v2 — Supabase Storage parity (2026-12-06).
// Buckets are DB rows (storage.buckets, migration 014): public flag,
// per-bucket size/mime limits, owner. Objects are disk files under
// data/storage/<bucket>/<path> + storage.objects rows. Every object row
// op runs AS the caller's role with the caller's JWT claims (db.queryAs:
// SET LOCAL ROLE + request.jwt.claims), so Postgres RLS enforces ownership
// — never bypassed except service_role (and the two documented system
// checks: bucket-empty counting and reconcile, both after an authz check).
//
// Interface (integrator wires this into core/server.js):
//   const storage = require("./lib/storage");
//   if (await storage.handle(req, res, parts, url, helpers)) return;
//   helpers = { send, readJson, readBody, bearer, requireAuth, db, jwt, env }
//   await storage.reconcile(helpers) -> { orphanRowsRemoved, orphanFiles }
//
// Routes:
//   /storage/v1/bucket[/:id[/empty]]            bucket CRUD (Supabase-shaped)
//   /storage/v1/object/:bucket/*path            upload/download/remove
//   /storage/v1/object/public/:bucket/*path     no-auth download, public only
//   /storage/v1/object/list/:bucket             list (prefix/limit/offset/sortBy)
//   /storage/v1/object/move | /copy             move/copy between keys/buckets
//   /storage/v1/object/sign/:bucket/*path       POST -> signed download URL
//   /storage/v1/object/upload/sign/:bucket/*path POST -> signed upload URL,
//                                                PUT ?token= uploads, no auth
//   /storage/v1/admin/reconcile                 POST, service_role
//   /storage/:bucket/*path                      legacy v1 routes, unchanged shapes
//
// Signed token format: base64url(JSON {b,p,exp,op,sub?,role?}) + "." +
// base64url(HMAC-SHA256(FB_JWT_SECRET, payloadB64)). Verified with
// timingSafeEqual; bucket+path+op must match the request exactly.
"use strict";
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { corsHeaders } = require("./utility");

const FB = path.join(__dirname, "..", "..");
// Same root server.js computes (path.join(FB, "data", "storage")); env
// override FB_STORAGE_ROOT is honored when the integrator provides one.
const DEFAULT_ROOT = path.join(FB, "data", "storage");
const BODY_LIMIT = 50 * 1024 * 1024; // hard cap per object, as legacy
const RESERVED_BUCKETS = new Set(["list", "sign", "move", "copy", "upload", "admin", "v1"]);
const MIME = {
  ".json": "application/json", ".txt": "text/plain", ".html": "text/html",
  ".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg",
  ".gif": "image/gif", ".webp": "image/webp", ".svg": "image/svg+xml",
  ".mp3": "audio/mpeg", ".mp4": "video/mp4", ".pdf": "application/pdf",
  ".md": "text/markdown", ".zip": "application/zip", ".csv": "text/csv",
  ".xml": "application/xml", ".bin": "application/octet-stream",
};

function fail(status, message) { return Object.assign(new Error(message), { status }); }

// Resolve helpers with safe fallbacks so handle()/reconcile() also work
// standalone (tests, CLI) when the integrator passes a partial set.
function ctx(helpers) {
  const h = helpers || {};
  const db = h.db || require("./db");
  const jwt = h.jwt || require("./jwt");
  const env = { ...(h.env || db.loadEnv()) };
  // Process env wins for the CORS allowlist (Render injects it there);
  // libHelpers already overlays FB_*, this keeps standalone use honest.
  if (process.env.FB_CORS_ORIGINS !== undefined)
    env.FB_CORS_ORIGINS = process.env.FB_CORS_ORIGINS;
  const secret = env.FB_JWT_SECRET;
  const send = h.send || ((res, status, obj) => {
    const body = typeof obj === "string" ? obj : JSON.stringify(obj);
    res.writeHead(status, {
      "content-type": typeof obj === "string" ? "text/html; charset=utf-8" : "application/json",
      ...corsHeaders(res.req, env),
    });
    res.end(body);
  });
  const readBody = h.readBody || ((req, limit = BODY_LIMIT) => new Promise((resolve, reject) => {
    const chunks = []; let size = 0;
    req.on("data", (c) => {
      size += c.length;
      if (size > limit) { req.destroy(); reject(new Error("body too large")); return; }
      chunks.push(c);
    });
    req.on("end", () => resolve(Buffer.concat(chunks)));
    req.on("error", reject);
  }));
  const readJson = h.readJson || (async (req) => {
    const buf = await readBody(req, 1024 * 1024);
    if (!buf.length) return {};
    try { return JSON.parse(buf.toString("utf8")); } catch { throw fail(400, "bad json"); }
  });
  const bearer = h.bearer || ((req) => {
    const m = String(req.headers.authorization || "").match(/^Bearer\s+(.+)$/i);
    return m ? m[1] : null;
  });
  const requireAuth = h.requireAuth || ((req, roles) => {
    const token = bearer(req);
    if (!token) throw fail(401, "missing bearer token");
    let claims;
    try { claims = jwt.verify(token, secret); }
    catch (e) { throw fail(401, "invalid token: " + e.message); }
    if (roles && !roles.includes(claims.role)) throw fail(403, "role " + claims.role + " not allowed here");
    return claims;
  });
  return {
    send, readJson, readBody, bearer, requireAuth, db, jwt, env, secret,
    root: env.FB_STORAGE_ROOT || DEFAULT_ROOT,
  };
}
function sendErr(c, res, status, message) {
  return c.send(res, status, { ok: false, error: message, message });
}

// ---------- validation / paths ----------
function validBucketId(id) {
  return typeof id === "string" && /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}$/.test(id) && !id.includes("..");
}
function decodePath(s) {
  try { return decodeURIComponent(s); } catch { throw fail(400, "bad path encoding"); }
}
// Object key: no leading slash, no empty/./.. segments, no backslashes,
// never a .owner sidecar. Trailing slash only where the caller allows it.
function validObjectPath(rel, allowTrailingSlash) {
  if (typeof rel !== "string" || rel.includes("\\") || rel.includes("\0")) return false;
  let p = rel;
  if (p.endsWith("/")) {
    if (!allowTrailingSlash) return false;
    p = p.slice(0, -1);
    if (p === "") return true;
  }
  if (p === "" || p.startsWith("/")) return false;
  for (const seg of p.split("/")) {
    if (seg === "" || seg === "." || seg === "..") return false;
  }
  if (p.endsWith(".owner")) return false;
  return true;
}
function objectFs(c, bucket, rel) {
  const root = path.join(c.root, bucket);
  const full = path.resolve(root, "." + path.sep + rel);
  if (!full.startsWith(root + path.sep) && full !== root) return null;
  return { root, full };
}
function sidecarOwner(full) {
  try { return fs.readFileSync(full + ".owner", "utf8").trim() || null; } catch { return null; }
}
function writeSidecar(full, owner) { fs.writeFileSync(full + ".owner", String(owner)); }
function extMime(rel) { return MIME[path.extname(rel).toLowerCase()] || "application/octet-stream"; }

// ---------- auth ----------
function callerOf(claims) {
  return claims ? (claims.sub || claims.role || "unknown") : "anon";
}
// Optional auth: no token -> null; a present-but-invalid token is a 401,
// never silently downgraded to anon.
function optionalAuth(c, req) {
  if (!c.bearer(req)) return null;
  return c.requireAuth(req, ["authenticated", "service_role", "anon"]);
}
function requireWriter(c, req) {
  return c.requireAuth(req, ["authenticated", "service_role"]);
}

// ---------- DB rows ----------
async function bucketRow(c, id) {
  const rows = await c.db.query(
    `SELECT id, name, public, file_size_limit, allowed_mime_types, owner, created_at, updated_at ` +
    `FROM storage.buckets WHERE id = ${c.db.lit(id)}`);
  return rows[0] || null;
}
function bucketJson(b) {
  return {
    id: b.id, name: b.name, public: !!b.public,
    file_size_limit: b.file_size_limit === null ? null : Number(b.file_size_limit),
    allowed_mime_types: b.allowed_mime_types || null,
    owner: b.owner || null, created_at: b.created_at, updated_at: b.updated_at,
  };
}
async function objectRowAs(c, role, claims, bucket, rel) {
  const rows = await c.db.queryAs(role, claims || {},
    `SELECT id, bucket, path, owner, size, mime, created_at, updated_at FROM storage.objects ` +
    `WHERE bucket = ${c.db.lit(bucket)} AND path = ${c.db.lit(rel)}`);
  return rows[0] || null;
}
// System existence check (service_role): used only to distinguish
// 404-vs-409/403 and to keep signed URLs from serving orphan files.
// Never returns content; the caller's own RLS check still gates access.
async function objectRowSystem(c, bucket, rel) {
  return objectRowAs(c, "service_role", { role: "service_role" }, bucket, rel);
}
async function requireBucket(c, id) {
  if (!validBucketId(id)) throw fail(400, "invalid bucket name");
  const b = await bucketRow(c, id);
  if (!b) throw fail(404, "bucket not found");
  return b;
}
function checkBucketLimits(bucket, size, mime) {
  const limit = bucket.file_size_limit === null || bucket.file_size_limit === undefined
    ? BODY_LIMIT : Math.min(Number(bucket.file_size_limit), BODY_LIMIT);
  if (size > limit) throw fail(413, `object exceeds bucket file size limit (${limit} bytes)`);
  const allowed = bucket.allowed_mime_types;
  if (Array.isArray(allowed) && allowed.length) {
    const ok = allowed.some((a) => {
      const pat = String(a).toLowerCase();
      return pat === mime || (pat.endsWith("/*") && mime.startsWith(pat.slice(0, -1)));
    });
    if (!ok) throw fail(415, `mime type ${mime} not allowed in this bucket`);
  }
  return limit;
}

// ---------- upload / download / delete primitives ----------
// Upload as `claims` (authenticated/service_role, or signed-upload claims).
// DB row first under RLS, then temp-file + rename; if the file write fails
// the row is cleaned up (deleted when newly inserted, restored when it was
// an overwrite) — fail-closed per the Dec 4 audit.
// Minimal multipart/form-data parser (supabase-js uploads via FormData):
// returns the file part's bytes + content-type. Fields like cacheControl
// are ignored. Binary-safe: splits on the boundary Buffer, never decodes.
function parseMultipart(buf, contentTypeHeader) {
  const m = /boundary=(?:"([^"]+)"|([^;]+))/.exec(contentTypeHeader || "");
  if (!m) throw fail(400, "multipart boundary missing");
  const boundary = Buffer.from("--" + (m[1] || m[2]).trim());
  let best = null;
  let pos = buf.indexOf(boundary);
  while (pos !== -1) {
    const partStart = pos + boundary.length;
    if (buf[partStart] === 45 && buf[partStart + 1] === 45) break; // closing --
    const headerEnd = buf.indexOf("\r\n\r\n", partStart);
    if (headerEnd === -1) break;
    const headers = buf.slice(partStart, headerEnd).toString("utf8");
    const dataStart = headerEnd + 4;
    const next = buf.indexOf(boundary, dataStart);
    if (next === -1) break;
    // Part data ends with CRLF before the boundary.
    const dataEnd = next >= 2 && buf[next - 2] === 13 && buf[next - 1] === 10 ? next - 2 : next;
    const disp = /content-disposition:[^\r\n]*/i.exec(headers);
    const nameM = disp && /name="([^"]*)"/.exec(disp[0]);
    const fileM = disp && /filename="([^"]*)"/.exec(disp[0]);
    const ctM = /content-type:\s*([^\r\n;]+)/i.exec(headers);
    const part = {
      name: nameM ? nameM[1] : "",
      filename: fileM ? fileM[1] : null,
      contentType: ctM ? ctM[1].trim().toLowerCase() : null,
      data: buf.slice(dataStart, dataEnd),
    };
    if (part.filename !== null || part.name === "file") { best = part; break; }
    if (!best) best = part;
    pos = next;
  }
  if (!best) throw fail(400, "no file part in multipart body");
  return best;
}

async function uploadObject(c, req, bucket, rel, claims, opts = {}) {
  const caller = callerOf(claims);
  const ctHeader = String(req.headers["content-type"] || "");
  const headerMime = ctHeader.split(";")[0].trim().toLowerCase();
  const isMultipart = headerMime === "multipart/form-data";
  let mime = opts.legacyMime || isMultipart ? extMime(rel)
    : (headerMime && headerMime !== "application/octet-stream" ? headerMime : extMime(rel));
  const limit = checkBucketLimits(bucket, 0, mime); // mime check before reading body
  let buf;
  try { buf = await c.readBody(req, Math.min(limit, BODY_LIMIT) + 1 + (isMultipart ? 65536 : 0)); }
  catch { throw fail(413, "request body too large"); }
  if (isMultipart) {
    const part = parseMultipart(buf, ctHeader);
    buf = part.data;
    if (!opts.legacyMime && part.contentType && part.contentType !== "application/octet-stream") {
      mime = part.contentType;
    }
    checkBucketLimits(bucket, buf.length, mime);
  }
  if (buf.length > limit) throw fail(413, `object exceeds bucket file size limit (${limit} bytes)`);
  const prev = await objectRowAs(c, claims.role, claims, bucket.id, rel).catch(() => null);
  if (prev && !opts.upsert && !opts.legacy) throw fail(409, "object already exists (send x-upsert: true to overwrite)");
  const lit = c.db.lit;
  const conflict = claims.role === "service_role"
    ? `ON CONFLICT (bucket, path) DO UPDATE SET size = EXCLUDED.size, mime = EXCLUDED.mime, updated_at = now()`
    : `ON CONFLICT (bucket, path) DO UPDATE SET size = EXCLUDED.size, mime = EXCLUDED.mime, updated_at = now() ` +
      `WHERE storage.objects.owner = ${lit(caller)}`;
  let rows;
  try {
    rows = await c.db.queryAs(claims.role, claims,
      `INSERT INTO storage.objects (bucket, path, owner, size, mime) ` +
      `VALUES (${lit(bucket.id)}, ${lit(rel)}, ${lit(caller)}, ${buf.length}, ${lit(mime)}) ` +
      `${conflict} RETURNING id, (xmax = 0) AS inserted`);
  } catch (e) {
    throw fail(403, "storage check rejected the upload");
  }
  if (!rows.length) throw fail(403, "not your object");
  const inserted = !!rows[0].inserted;
  const bp = objectFs(c, bucket.id, rel);
  const tmp = bp.full + ".tmp-" + crypto.randomBytes(6).toString("hex");
  try {
    fs.mkdirSync(path.dirname(bp.full), { recursive: true });
    fs.writeFileSync(tmp, buf);
    fs.renameSync(tmp, bp.full);
    writeSidecar(bp.full, prev && claims.role === "service_role" ? prev.owner : caller);
  } catch (e) {
    try { fs.unlinkSync(tmp); } catch {}
    // Clean the DB row back up so metadata never points at a missing file.
    try {
      if (inserted) {
        await c.db.queryAs(claims.role, claims,
          `DELETE FROM storage.objects WHERE bucket = ${lit(bucket.id)} AND path = ${lit(rel)} RETURNING id`);
      } else if (prev) {
        await c.db.queryAs(claims.role, claims,
          `UPDATE storage.objects SET size = ${Number(prev.size)}, mime = ${lit(prev.mime)}, updated_at = now() ` +
          `WHERE bucket = ${lit(bucket.id)} AND path = ${lit(rel)} RETURNING id`);
      }
    } catch {}
    throw fail(500, "storage write failed");
  }
  return { size: buf.length, mime, inserted };
}

// Gate + serve one file. Row must be visible to the caller under RLS, or a
// legacy sidecar must vouch for it (owner match, or public bucket). No row
// AND no sidecar = refuse, even if a file sits on disk (fail-closed).
async function serveObject(c, res, bucket, rel, role, claims, opts = {}) {
  const bp = objectFs(c, bucket.id, rel);
  if (!bp || !fs.existsSync(bp.full) || !fs.statSync(bp.full).isFile()) {
    throw fail(404, "not found");
  }
  let row = null;
  try { row = await objectRowAs(c, role, claims, bucket.id, rel); }
  catch { throw fail(500, "storage check failed"); }
  if (!row) {
    const owner = sidecarOwner(bp.full);
    const caller = callerOf(claims);
    if (!owner) throw fail(404, "not found");
    if (owner !== caller && !bucket.public && role !== "service_role") throw fail(404, "not found");
  }
  const data = fs.readFileSync(bp.full);
  // Direct downloads obey FB_CORS_ORIGINS like every other surface.
  // This hardcoded "*" was the documented known gap: setting an
  // allowlist still let any site read public/signed objects cross-origin.
  res.writeHead(200, {
    "content-type": opts.legacyMime ? extMime(rel) : ((row && row.mime) || extMime(rel)),
    "content-length": String(data.length),
    ...corsHeaders(res.req, c.env),
  });
  res.end(data);
  return true;
}

// Delete one object as the caller. Returns true when something was removed.
// Not-owner -> 403; no row + no sidecar -> 404 (refuse, fail-closed).
async function deleteObject(c, bucket, rel, claims) {
  const caller = callerOf(claims);
  const bp = objectFs(c, bucket.id, rel);
  if (!bp) throw fail(400, "invalid object path");
  const fileExists = fs.existsSync(bp.full) && fs.statSync(bp.full).isFile();
  let rows;
  try {
    rows = await c.db.queryAs(claims.role, claims,
      `DELETE FROM storage.objects WHERE bucket = ${c.db.lit(bucket.id)} AND path = ${c.db.lit(rel)} RETURNING id`);
  } catch { throw fail(500, "storage check failed"); }
  if (!rows.length) {
    if (!fileExists) throw fail(404, "not found");
    const owner = sidecarOwner(bp.full);
    if (!owner) throw fail(404, "not found");
    if (owner !== caller && claims.role !== "service_role") throw fail(403, "not your object");
  }
  try { fs.unlinkSync(bp.full); } catch {}
  try { fs.unlinkSync(bp.full + ".owner"); } catch {}
  return true;
}

// ---------- signed URLs ----------
function signToken(c, payload) {
  if (!c.secret) throw fail(500, "FB_JWT_SECRET missing");
  const p = Buffer.from(JSON.stringify(payload)).toString("base64url");
  const sig = crypto.createHmac("sha256", c.secret).update(p).digest();
  return p + "." + sig.toString("base64url");
}
function verifyToken(c, token, expect) {
  if (!c.secret) throw fail(500, "FB_JWT_SECRET missing");
  const parts = String(token || "").split(".");
  if (parts.length !== 2) throw fail(401, "invalid signed token");
  const expected = crypto.createHmac("sha256", c.secret).update(parts[0]).digest();
  const given = Buffer.from(parts[1], "base64url");
  if (given.length !== expected.length || !crypto.timingSafeEqual(given, expected)) {
    throw fail(401, "invalid signed token");
  }
  let payload;
  try { payload = JSON.parse(Buffer.from(parts[0], "base64url").toString("utf8")); }
  catch { throw fail(401, "invalid signed token"); }
  if (!payload.exp || Math.floor(Date.now() / 1000) > payload.exp) throw fail(401, "signed token expired");
  if (payload.b !== expect.bucket || payload.p !== expect.path || payload.op !== expect.op) {
    throw fail(401, "signed token does not match this object");
  }
  return payload;
}
function expiresIn(body, fallback) {
  const n = body && body.expiresIn !== undefined ? Number(body.expiresIn) : fallback;
  if (!Number.isFinite(n) || n <= 0) throw fail(400, "expiresIn must be a positive number of seconds");
  return Math.min(Math.floor(n), 7 * 24 * 3600);
}
function encodeKey(rel) { return rel.split("/").map(encodeURIComponent).join("/"); }

// ---------- bucket API ----------
function bucketOptions(body) {
  const out = {};
  if (body.public !== undefined) out.public = !!body.public;
  const limit = body.fileSizeLimit !== undefined ? body.fileSizeLimit : body.file_size_limit;
  if (limit !== undefined) {
    if (limit !== null && (!Number.isFinite(Number(limit)) || Number(limit) <= 0)) {
      throw fail(400, "fileSizeLimit must be a positive number of bytes or null");
    }
    out.file_size_limit = limit === null ? null : Math.floor(Number(limit));
  }
  const mimes = body.allowedMimeTypes !== undefined ? body.allowedMimeTypes : body.allowed_mime_types;
  if (mimes !== undefined) {
    if (mimes !== null && (!Array.isArray(mimes) || mimes.some((m) => typeof m !== "string"))) {
      throw fail(400, "allowedMimeTypes must be an array of strings or null");
    }
    out.allowed_mime_types = mimes;
  }
  if (body.name !== undefined) out.name = String(body.name);
  return out;
}
function mimeArrayLit(c, arr) {
  if (arr === null || arr === undefined) return "NULL";
  return "ARRAY[" + arr.map((m) => c.db.lit(m)).join(",") + "]::text[]";
}

async function bucketApi(c, req, res, rest, url) {
  const lit = c.db.lit;
  // POST /storage/v1/bucket — create
  if (rest.length === 0 && req.method === "POST") {
    const claims = requireWriter(c, req);
    const body = await c.readJson(req).catch(() => { throw fail(400, "bad json"); });
    const id = String(body.id || body.name || "");
    if (!validBucketId(id)) throw fail(400, "invalid bucket name");
    if (RESERVED_BUCKETS.has(id.toLowerCase())) throw fail(400, "bucket name is reserved");
    const opts = bucketOptions(body);
    const owner = claims.sub || null;
    let rows;
    try {
      rows = await c.db.queryAs(claims.role, claims,
        `INSERT INTO storage.buckets (id, name, public, file_size_limit, allowed_mime_types, owner) VALUES (` +
        `${lit(id)}, ${lit(opts.name || id)}, ${opts.public ? "true" : "false"}, ` +
        `${opts.file_size_limit === undefined || opts.file_size_limit === null ? "NULL" : opts.file_size_limit}, ` +
        `${mimeArrayLit(c, opts.allowed_mime_types)}, ${lit(owner)}) RETURNING id`);
    } catch (e) {
      if (/duplicate|unique/i.test(e.message)) throw fail(409, "bucket already exists");
      throw fail(403, "bucket create rejected");
    }
    if (!rows.length) throw fail(403, "bucket create rejected");
    fs.mkdirSync(path.join(c.root, id), { recursive: true });
    const b = await bucketRow(c, id);
    return c.send(res, 200, { ...bucketJson(b), name: b.id });
  }
  // GET /storage/v1/bucket — list. Private bucket metadata is
  // owner/service_role only (2026-12-23 audit fix: any anonymous
  // sign-in could enumerate every bucket name + public flag).
  if (rest.length === 0 && req.method === "GET") {
    const claims = requireWriter(c, req);
    const visible = claims.role === "service_role"
      ? "" : ` WHERE public = true OR owner = ${c.db.lit(claims.sub || "")}`;
    const rows = await c.db.queryAs(claims.role, claims,
      `SELECT id, name, public, file_size_limit, allowed_mime_types, owner, created_at, updated_at ` +
      `FROM storage.buckets${visible} ORDER BY created_at, id`);
    return c.send(res, 200, rows.map(bucketJson));
  }
  if (rest.length >= 1) {
    const id = decodePath(rest[0]);
    // POST /storage/v1/bucket/:id/empty
    if (rest.length === 2 && rest[1] === "empty" && req.method === "POST") {
      const claims = requireWriter(c, req);
      const bucket = await requireBucket(c, id);
      if (claims.role !== "service_role" && bucket.owner !== claims.sub) {
        throw fail(403, "only the bucket owner or service_role can empty a bucket");
      }
      const removed = await emptyBucket(c, bucket);
      return c.send(res, 200, { ok: true, message: "Successfully emptied", removed });
    }
    if (rest.length !== 1) throw fail(404, "not found");
    if (req.method === "GET") {
      const claims = optionalAuth(c, req);
      const bucket = await requireBucket(c, id);
      const visible = bucket.public || (claims &&
        (claims.role === "service_role" || bucket.owner === claims.sub));
      if (!visible) throw fail(404, "bucket not found");
      return c.send(res, 200, bucketJson(bucket));
    }
    if (req.method === "PUT") {
      const claims = requireWriter(c, req);
      const bucket = await requireBucket(c, id);
      const body = await c.readJson(req).catch(() => { throw fail(400, "bad json"); });
      const opts = bucketOptions(body);
      const sets = ["updated_at = now()"];
      if (opts.public !== undefined) sets.push(`public = ${opts.public ? "true" : "false"}`);
      if (opts.file_size_limit !== undefined) {
        sets.push(`file_size_limit = ${opts.file_size_limit === null ? "NULL" : opts.file_size_limit}`);
      }
      if (opts.allowed_mime_types !== undefined) {
        sets.push(`allowed_mime_types = ${mimeArrayLit(c, opts.allowed_mime_types)}`);
      }
      if (opts.name !== undefined) sets.push(`name = ${lit(opts.name)}`);
      let rows;
      try {
        rows = await c.db.queryAs(claims.role, claims,
          `UPDATE storage.buckets SET ${sets.join(", ")} WHERE id = ${lit(id)} RETURNING id`);
      } catch (e) {
        if (/duplicate|unique/i.test(e.message)) throw fail(409, "bucket name already exists");
        throw e;
      }
      if (!rows.length) throw fail(403, "only the bucket owner or service_role can update this bucket");
      return c.send(res, 200, { ok: true, message: "Successfully updated", bucket: bucketJson(await bucketRow(c, id)) });
    }
    if (req.method === "DELETE") {
      const claims = requireWriter(c, req);
      const bucket = await requireBucket(c, id);
      const force = url.searchParams.get("force") === "1";
      if (force && claims.role !== "service_role") throw fail(403, "force delete requires service_role");
      // System count: the caller's RLS view could miss other users' rows
      // in a private bucket, and deleting the bucket would orphan them.
      const countRows = await c.db.queryAs("service_role", { role: "service_role" },
        `SELECT count(*)::int AS n FROM storage.objects WHERE bucket = ${lit(id)}`);
      const n = countRows[0] ? Number(countRows[0].n) : 0;
      if (n > 0 && !force) throw fail(409, "bucket not empty");
      if (n > 0 && force) await emptyBucket(c, bucket);
      const rows = await c.db.queryAs(claims.role, claims,
        `DELETE FROM storage.buckets WHERE id = ${lit(id)} RETURNING id`);
      if (!rows.length) throw fail(403, "only the bucket owner or service_role can delete this bucket");
      try { fs.rmdirSync(path.join(c.root, id)); } catch {}
      return c.send(res, 200, { ok: true, message: "Successfully deleted" });
    }
  }
  throw fail(404, "not found");
}

// Remove every object (row + file + sidecar) in a bucket. Caller must
// already be authorized (bucket owner or service_role); row deletion runs
// as service_role because objects may belong to other users.
async function emptyBucket(c, bucket) {
  const rows = await c.db.queryAs("service_role", { role: "service_role" },
    `SELECT path FROM storage.objects WHERE bucket = ${c.db.lit(bucket.id)}`);
  await c.db.queryAs("service_role", { role: "service_role" },
    `DELETE FROM storage.objects WHERE bucket = ${c.db.lit(bucket.id)} RETURNING id`);
  for (const r of rows) {
    const bp = objectFs(c, bucket.id, r.path);
    if (!bp) continue;
    try { fs.unlinkSync(bp.full); } catch {}
    try { fs.unlinkSync(bp.full + ".owner"); } catch {}
  }
  return rows.length;
}

// ---------- object API ----------
async function listObjects(c, req, res, bucketId) {
  const bucket = await requireBucket(c, bucketId);
  const claims = optionalAuth(c, req);
  if (!claims && !bucket.public) throw fail(401, "missing bearer token");
  const body = await c.readJson(req).catch(() => { throw fail(400, "bad json"); });
  const prefix = String(body.prefix || "").replace(/^\/+/, "");
  if (prefix && !validObjectPath(prefix.replace(/\/$/, ""), false) && prefix !== "") {
    throw fail(400, "invalid prefix");
  }
  const limit = Math.min(Math.max(Number(body.limit) || 100, 1), 1000);
  const offset = Math.max(Number(body.offset) || 0, 0);
  const role = claims ? claims.role : "anon";
  const like = prefix.replace(/[%_\\]/g, "\\$&") + "%";
  const rows = await c.db.queryAs(role, claims || {},
    `SELECT path, size, mime, created_at, updated_at FROM storage.objects ` +
    `WHERE bucket = ${c.db.lit(bucket.id)} AND path LIKE ${c.db.lit(like)} ESCAPE '\\' ORDER BY path LIMIT 10000`);
  const seen = new Map();
  for (const r of rows) {
    const rest = r.path.slice(prefix.length);
    if (!rest) continue;
    const seg = rest.split("/")[0];
    const isDir = rest.includes("/");
    if (body.search && !seg.includes(String(body.search))) continue;
    if (!seen.has(seg)) {
      seen.set(seg, isDir
        ? { name: seg, id: null, updated_at: null, created_at: null, last_accessed_at: null, metadata: null }
        : {
            name: seg, id: r.path, updated_at: r.updated_at, created_at: r.created_at,
            last_accessed_at: r.updated_at,
            metadata: { size: Number(r.size), mimetype: r.mime, cacheControl: "3600" },
          });
    }
  }
  let entries = [...seen.values()];
  const sortBy = body.sortBy || {};
  const col = ["name", "created_at", "updated_at"].includes(sortBy.column) ? sortBy.column : "name";
  const dir = sortBy.order === "desc" ? -1 : 1;
  entries.sort((a, b) => String(a[col] || "").localeCompare(String(b[col] || "")) * dir);
  entries = entries.slice(offset, offset + limit);
  return c.send(res, 200, entries);
}

async function moveCopy(c, req, res, isMove) {
  const claims = requireWriter(c, req);
  const body = await c.readJson(req).catch(() => { throw fail(400, "bad json"); });
  const srcBucketId = String(body.bucketId || body.bucket_id || "");
  const dstBucketId = String(body.destinationBucket || body.destination_bucket || srcBucketId);
  const srcKey = String(body.sourceKey || body.source_key || "");
  const dstKey = String(body.destinationKey || body.destination_key || "");
  if (!validObjectPath(srcKey, false) || !validObjectPath(dstKey, false)) {
    throw fail(400, "invalid source or destination key");
  }
  if (srcBucketId === dstBucketId && srcKey === dstKey) throw fail(400, "source and destination are the same");
  const srcBucket = await requireBucket(c, srcBucketId);
  const dstBucket = await requireBucket(c, dstBucketId);
  const caller = callerOf(claims);
  const srcRow = await objectRowAs(c, claims.role, claims, srcBucket.id, srcKey);
  const srcFs = objectFs(c, srcBucket.id, srcKey);
  const dstFs = objectFs(c, dstBucket.id, dstKey);
  if (!srcRow) {
    const owner = srcFs && fs.existsSync(srcFs.full) ? sidecarOwner(srcFs.full) : null;
    if (!owner || (owner !== caller && claims.role !== "service_role")) throw fail(404, "source object not found");
  }
  if (!srcFs || !fs.existsSync(srcFs.full)) throw fail(404, "source object not found");
  if (isMove && srcRow && srcRow.owner !== caller && claims.role !== "service_role") {
    throw fail(403, "not your object");
  }
  const size = fs.statSync(srcFs.full).size;
  const mime = (srcRow && srcRow.mime) || extMime(srcKey);
  checkBucketLimits(dstBucket, size, mime);
  if (await objectRowSystem(c, dstBucket.id, dstKey)) throw fail(409, "destination object already exists");
  if (fs.existsSync(dstFs.full)) throw fail(409, "destination object already exists");
  fs.mkdirSync(path.dirname(dstFs.full), { recursive: true });
  fs.copyFileSync(srcFs.full, dstFs.full);
  const lit = c.db.lit;
  let rows;
  try {
    rows = await c.db.queryAs(claims.role, claims,
      `INSERT INTO storage.objects (bucket, path, owner, size, mime) VALUES (` +
      `${lit(dstBucket.id)}, ${lit(dstKey)}, ${lit(caller)}, ${size}, ${lit(mime)}) RETURNING id`);
  } catch (e) {
    try { fs.unlinkSync(dstFs.full); } catch {}
    throw fail(403, "storage check rejected the " + (isMove ? "move" : "copy"));
  }
  if (!rows.length) {
    try { fs.unlinkSync(dstFs.full); } catch {}
    throw fail(403, "storage check rejected the " + (isMove ? "move" : "copy"));
  }
  writeSidecar(dstFs.full, caller);
  if (isMove) {
    try {
      await deleteObject(c, srcBucket, srcKey, claims);
    } catch (e) {
      // Roll the destination back so a failed move loses nothing.
      try {
        await c.db.queryAs(claims.role, claims,
          `DELETE FROM storage.objects WHERE bucket = ${lit(dstBucket.id)} AND path = ${lit(dstKey)} RETURNING id`);
      } catch {}
      try { fs.unlinkSync(dstFs.full); } catch {}
      try { fs.unlinkSync(dstFs.full + ".owner"); } catch {}
      throw e;
    }
  }
  return c.send(res, 200, {
    ok: true, message: isMove ? "Successfully moved" : "Successfully copied",
    bucket: dstBucket.id, path: dstKey,
  });
}

async function objectApi(c, req, res, rest, url) {
  // rest = segments after /storage/v1/object
  if (!rest.length) throw fail(404, "not found");
  const head = rest[0];

  if ((head === "move" || head === "copy") && rest.length === 1 && req.method === "POST") {
    return moveCopy(c, req, res, head === "move");
  }
  if (head === "list" && rest.length === 2 && req.method === "POST") {
    return listObjects(c, req, res, decodePath(rest[1]));
  }
  // /object/sign/:bucket/*path — POST mints signed download URL,
  // GET ?token= serves it (Supabase signedURL shape: /object/sign/...
  // with the client prepending <base>/storage/v1).
  if (head === "sign" && rest.length >= 3 && req.method === "GET") {
    const bucket = await requireBucket(c, decodePath(rest[1]));
    const rel = decodePath(rest.slice(2).join("/"));
    if (!validObjectPath(rel, false)) throw fail(400, "invalid object path");
    verifyToken(c, url.searchParams.get("token"), { bucket: bucket.id, path: rel, op: "download" });
    const row = await objectRowSystem(c, bucket.id, rel);
    const bp = objectFs(c, bucket.id, rel);
    if (!row && !(bp && fs.existsSync(bp.full) && sidecarOwner(bp.full))) throw fail(404, "not found");
    return serveObject(c, res, bucket, rel, "service_role", { role: "service_role" });
  }
  if (head === "sign" && rest.length >= 3 && req.method === "POST") {
    const claims = requireWriter(c, req);
    const bucket = await requireBucket(c, decodePath(rest[1]));
    const rel = decodePath(rest.slice(2).join("/"));
    if (!validObjectPath(rel, false)) throw fail(400, "invalid object path");
    const row = await objectRowAs(c, claims.role, claims, bucket.id, rel);
    if (!row) {
      const bp = objectFs(c, bucket.id, rel);
      const owner = bp && fs.existsSync(bp.full) ? sidecarOwner(bp.full) : null;
      if (!owner || (owner !== callerOf(claims) && !bucket.public && claims.role !== "service_role")) {
        throw fail(404, "object not found");
      }
    }
    const body = await c.readJson(req).catch(() => { throw fail(400, "bad json"); });
    const exp = Math.floor(Date.now() / 1000) + expiresIn(body, 3600);
    const token = signToken(c, { b: bucket.id, p: rel, exp, op: "download" });
    const signedURL = `/object/sign/${bucket.id}/${encodeKey(rel)}?token=${token}`;
    return c.send(res, 200, { ok: true, signedURL, signedUrl: signedURL, path: rel });
  }
  // /object/upload/sign/:bucket/*path — POST mints, PUT ?token= uploads
  if (head === "upload" && rest[1] === "sign" && rest.length >= 4) {
    const bucket = await requireBucket(c, decodePath(rest[2]));
    const rel = decodePath(rest.slice(3).join("/"));
    if (!validObjectPath(rel, false)) throw fail(400, "invalid object path");
    const token = url.searchParams.get("token");
    if (req.method === "PUT" || (req.method === "POST" && token)) {
      const payload = verifyToken(c, token, { bucket: bucket.id, path: rel, op: "upload" });
      const claims = { sub: payload.sub, role: payload.role || "authenticated" };
      const r = await uploadObject(c, req, bucket, rel, claims, { upsert: true });
      return c.send(res, 200, { ok: true, Key: `${bucket.id}/${rel}`, path: rel, fullPath: `${bucket.id}/${rel}`, size: r.size });
    }
    if (req.method === "POST") {
      const claims = requireWriter(c, req);
      const existing = await objectRowSystem(c, bucket.id, rel);
      if (existing && existing.owner !== callerOf(claims) && claims.role !== "service_role") {
        throw fail(403, "not your object");
      }
      const body = await c.readJson(req).catch(() => ({}));
      const exp = Math.floor(Date.now() / 1000) + expiresIn(body, 7200);
      const tok = signToken(c, { b: bucket.id, p: rel, exp, op: "upload", sub: claims.sub, role: claims.role });
      const signedURL = `/storage/v1/object/upload/sign/${bucket.id}/${encodeKey(rel)}?token=${tok}`;
      const urlField = `/object/upload/sign/${bucket.id}/${encodeKey(rel)}?token=${tok}`;
      return c.send(res, 200, { ok: true, signedURL, signedUrl: signedURL, url: urlField, token: tok, path: rel });
    }
    throw fail(405, "method not allowed");
  }
  // GET /object/public/:bucket/*path — no auth, public buckets only.
  // (A lone segment after "public" is the legacy bucket named "public"
  // via the authenticated route below, e.g. /object/public/file.txt.)
  if (head === "public" && rest.length >= 3 && req.method === "GET") {
    const bucket = await requireBucket(c, decodePath(rest[1]));
    if (!bucket.public) throw fail(404, "not found");
    const rel = decodePath(rest.slice(2).join("/"));
    if (!validObjectPath(rel, false)) throw fail(400, "invalid object path");
    return serveObject(c, res, bucket, rel, "anon", {});
  }

  // /object/:bucket[/ *path]
  const bucket = await requireBucket(c, decodePath(head));
  const rel = rest.length > 1 ? decodePath(rest.slice(1).join("/")) : "";

  if ((req.method === "POST" || req.method === "PUT") && rel) {
    if (!validObjectPath(rel, false)) throw fail(400, "invalid object path");
    const claims = requireWriter(c, req);
    const upsert = String(req.headers["x-upsert"] || "").toLowerCase() === "true" || req.method === "PUT";
    const r = await uploadObject(c, req, bucket, rel, claims, { upsert });
    return c.send(res, 200, { ok: true, Key: `${bucket.id}/${rel}`, path: rel, fullPath: `${bucket.id}/${rel}`, size: r.size });
  }
  if (req.method === "GET" && rel) {
    if (!validObjectPath(rel, false)) throw fail(400, "invalid object path");
    const token = url.searchParams.get("token");
    if (token) {
      verifyToken(c, token, { bucket: bucket.id, path: rel, op: "download" });
      // Token is the authorization, but an orphan file (row deleted) must
      // not be served: require a row or a sidecar to still vouch for it.
      const row = await objectRowSystem(c, bucket.id, rel);
      const bp = objectFs(c, bucket.id, rel);
      if (!row && !(bp && fs.existsSync(bp.full) && sidecarOwner(bp.full))) throw fail(404, "not found");
      return serveObject(c, res, bucket, rel, "service_role", { role: "service_role" });
    }
    const claims = optionalAuth(c, req);
    if (!claims && !bucket.public) throw fail(401, "missing bearer token");
    const role = claims ? claims.role : "anon";
    return serveObject(c, res, bucket, rel, role, claims || {});
  }
  if (req.method === "DELETE" && !rel) {
    // Bulk remove: DELETE /object/:bucket { prefixes: [...] }
    const claims = requireWriter(c, req);
    const body = await c.readJson(req).catch(() => { throw fail(400, "bad json"); });
    const prefixes = Array.isArray(body.prefixes) ? body.prefixes : [];
    const removed = [];
    for (const p of prefixes) {
      const key = String(p);
      if (!validObjectPath(key, false)) continue;
      try {
        await deleteObject(c, bucket, key, claims);
        removed.push({ name: key, bucket_id: bucket.id });
      } catch { /* not owned / not found: Supabase silently skips these */ }
    }
    return c.send(res, 200, removed);
  }
  if (req.method === "DELETE" && rel) {
    if (!validObjectPath(rel, false)) throw fail(400, "invalid object path");
    const claims = requireWriter(c, req);
    await deleteObject(c, bucket, rel, claims);
    return c.send(res, 200, [{ name: rel, bucket_id: bucket.id }]);
  }
  throw fail(404, "not found");
}

// ---------- legacy /storage/:bucket/*path ----------
// Same shapes as the v1 storageHandler, with the Dec 4 fail-closed rules:
// list failure is 503 (never an unfiltered disk listing), GET/DELETE of a
// file with no DB row and no sidecar owner is refused, and a failed file
// write cleans up its DB row (in uploadObject).
async function legacyApi(c, req, res, parts, url) {
  const bucketId = decodePath(parts[1] || "");
  const rel = decodePath(parts.slice(2).join("/"));
  const bucket = await bucketRow(c, bucketId).catch(() => null);
  if (!bucket) return sendErr(c, res, 404, "bucket not found");
  if (rel && !validObjectPath(rel, true)) return sendErr(c, res, 404, "not found");
  const isWrite = ["PUT", "POST", "DELETE"].includes(req.method);
  let claims = null;
  if (isWrite || !bucket.public) {
    try { claims = c.requireAuth(req, ["authenticated", "service_role"]); }
    catch (e) { return sendErr(c, res, e.status || 401, e.message); }
  } else {
    try { claims = optionalAuth(c, req); }
    catch (e) { return sendErr(c, res, e.status || 401, e.message); }
  }
  const role = claims ? claims.role : "anon";

  if (req.method === "GET" && (url.searchParams.get("list") === "1" || rel === "" || rel.endsWith("/"))) {
    let rows;
    try {
      rows = await c.db.queryAs(role, claims || {},
        `SELECT path, size, mime FROM storage.objects WHERE bucket = ${c.db.lit(bucket.id)} ORDER BY path LIMIT 1000`);
    } catch {
      return sendErr(c, res, 503, "storage list unavailable");
    }
    const prefix = rel === "" ? "" : (rel.endsWith("/") ? rel : rel + "/");
    const seen = new Map();
    for (const r of rows) {
      if (!r.path.startsWith(prefix)) continue;
      const rest = r.path.slice(prefix.length);
      if (!rest) continue;
      const seg = rest.split("/")[0];
      const isDir = rest.includes("/");
      if (!seen.has(seg)) seen.set(seg, { name: seg, size: isDir ? 0 : Number(r.size), mtime: null, dir: isDir });
    }
    return c.send(res, 200, { ok: true, bucket: bucket.id, path: rel, entries: [...seen.values()] });
  }
  if (req.method === "GET") {
    return serveObject(c, res, bucket, rel, role, claims || {}, { legacyMime: true });
  }
  if (req.method === "PUT" || req.method === "POST") {
    if (!rel || rel.endsWith("/")) return sendErr(c, res, 400, "object path required");
    const r = await uploadObject(c, req, bucket, rel, claims, { upsert: true, legacy: true, legacyMime: true });
    return c.send(res, 200, { ok: true, bucket: bucket.id, path: rel, size: r.size, by: claims.email || claims.role });
  }
  if (req.method === "DELETE") {
    const bp = objectFs(c, bucket.id, rel);
    if (!bp || !fs.existsSync(bp.full)) return sendErr(c, res, 404, "not found");
    await deleteObject(c, bucket, rel, claims);
    return c.send(res, 200, { ok: true, deleted: rel });
  }
  return sendErr(c, res, 405, "method not allowed");
}

// ---------- reconcile ----------
// Rows whose file is gone are deleted (metadata must not point at missing
// files, e.g. after a redeploy wiped the disk). Files with no row are only
// reported — reconcile never deletes files.
async function reconcile(helpers) {
  const c = ctx(helpers);
  const rows = await c.db.queryAs("service_role", { role: "service_role" },
    `SELECT bucket, path FROM storage.objects ORDER BY bucket, path`);
  const rowKeys = new Set(rows.map((r) => r.bucket + "/" + r.path));
  let orphanRowsRemoved = 0;
  for (const r of rows) {
    const bp = objectFs(c, r.bucket, r.path);
    const exists = bp && fs.existsSync(bp.full) && fs.statSync(bp.full).isFile();
    if (!exists) {
      const del = await c.db.queryAs("service_role", { role: "service_role" },
        `DELETE FROM storage.objects WHERE bucket = ${c.db.lit(r.bucket)} AND path = ${c.db.lit(r.path)} RETURNING id`);
      if (del.length) orphanRowsRemoved++;
    }
  }
  const orphanFiles = [];
  const walk = (dir, prefix) => {
    let names;
    try { names = fs.readdirSync(dir); } catch { return; }
    for (const name of names) {
      if (name.endsWith(".owner") || name.includes(".tmp-")) continue;
      const full = path.join(dir, name);
      const rel = prefix ? prefix + "/" + name : name;
      let st;
      try { st = fs.statSync(full); } catch { continue; }
      if (st.isDirectory()) walk(full, rel);
      else if (!rowKeys.has(rel)) orphanFiles.push(rel);
    }
  };
  walk(c.root, "");
  return { orphanRowsRemoved, orphanFiles: orphanFiles.sort() };
}

// ---------- entry point ----------
// Returns true when the request was a storage route (handled, including
// errors), false for anything else so the integrator can fall through.
async function handle(req, res, parts, url, helpers) {
  if (!parts || parts[0] !== "storage") return false;
  const c = ctx(helpers);
  try {
    if (parts[1] === "v1") {
      if (parts[2] === "bucket") { await bucketApi(c, req, res, parts.slice(3), url); return true; }
      if (parts[2] === "object") { await objectApi(c, req, res, parts.slice(3), url); return true; }
      if (parts[2] === "admin" && parts[3] === "reconcile" && req.method === "POST") {
        c.requireAuth(req, ["service_role"]);
        const r = await reconcile(helpers);
        c.send(res, 200, { ok: true, ...r });
        return true;
      }
      sendErr(c, res, 404, "not found");
      return true;
    }
    await legacyApi(c, req, res, parts, url);
    return true;
  } catch (e) {
    if (!res.headersSent) sendErr(c, res, e.status || 500, e.message || "storage error");
    return true;
  }
}

module.exports = { handle, reconcile, _internals: { ctx, serveObject } };
