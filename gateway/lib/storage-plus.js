// FrancoBase Storage parity+ (2026-12-15):
//   GET  /storage/v1/render/image/:bucket/*?width=&height=&quality=&format=
//        Image transform via ffmpeg (public buckets, or JWT for private).
//   TUS  /storage/v1/upload/resumable[/:id]  resumable uploads
//        (POST create, HEAD offset, PATCH chunk; authenticated).
//   S3   /storage/v1/s3[/:bucket[/:key]]  SigV4 (FB_S3_ACCESS_KEY /
//        FB_S3_SECRET_KEY env), GET/PUT/DELETE/HEAD + list XML.
//        Service-level credentials: bypasses RLS like Supabase S3 keys.
"use strict";
const crypto = require("crypto");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { spawn } = require("child_process");
const { corsHeaders } = require("./utility");

const DEFAULT_ROOT = path.join(__dirname, "..", "..", "data", "storage");
const BUCKET_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}$/;

function validRel(rel) {
  if (!rel || rel.includes("\\") || rel.includes("\0") || rel.startsWith("/")) return false;
  return rel.split("/").every((s) => s && s !== "." && s !== "..") && !rel.endsWith(".owner");
}
function fsPath(root, bucket, rel) {
  const base = path.join(root, bucket);
  const full = path.resolve(base, "." + path.sep + rel);
  return full.startsWith(base + path.sep) ? full : null;
}
function xmlEsc(s) {
  return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

// ---------- image render ----------
async function renderImage(c, req, res, parts, url) {
  const bucket = parts[4], rel = parts.slice(5).map(decodeURIComponent).join("/");
  if (!BUCKET_RE.test(bucket || "") || !validRel(rel)) return c.fail(400, "bad path");
  const rows = await c.db.query(
    `SELECT public FROM storage.buckets WHERE id = ${c.db.lit(bucket)}`);
  if (!rows[0]) return c.fail(404, "bucket not found");
  if (!rows[0].public) {
    try { c.requireAuth(req, ["authenticated", "service_role"]); }
    catch (e) { return c.fail(e.status || 401, e.message); }
  }
  const full = fsPath(c.root, bucket, rel);
  if (!full || !fs.existsSync(full)) return c.fail(404, "object not found");
  const width = Math.min(Math.max(parseInt(url.searchParams.get("width"), 10) || 0, 0), 4000);
  const height = Math.min(Math.max(parseInt(url.searchParams.get("height"), 10) || 0, 0), 4000);
  const quality = Math.min(Math.max(parseInt(url.searchParams.get("quality"), 10) || 80, 1), 100);
  const format = ["jpeg", "png", "webp"].includes(url.searchParams.get("format"))
    ? url.searchParams.get("format") : "jpeg";
  const scale = width || height
    ? `scale=${width || -2}:${height || -2}:force_original_aspect_ratio=decrease` : "null";
  const args = ["-v", "error", "-i", full, "-vf", scale, "-frames:v", "1"];
  if (format === "jpeg") args.push("-q:v", String(Math.round(31 - quality * 0.29)), "-f", "image2pipe", "-c:v", "mjpeg");
  else if (format === "png") args.push("-f", "image2pipe", "-c:v", "png");
  else args.push("-quality", String(quality), "-f", "image2pipe", "-c:v", "libwebp");
  args.push("-");
  const child = spawn(c.env.FB_FFMPEG_BIN || "ffmpeg", args);
  const chunks = [];
  child.stdout.on("data", (d) => chunks.push(d));
  child.on("error", () => { if (!res.headersSent) c.fail(500, "ffmpeg unavailable"); });
  child.on("close", (code) => {
    if (res.headersSent) return;
    if (code !== 0 || !chunks.length) return c.fail(422, "image transform failed");
    res.writeHead(200, { "Content-Type": "image/" + format,
      "Cache-Control": "public, max-age=3600", ...c.cors });
    res.end(Buffer.concat(chunks));
  });
  return true;
}

// ---------- TUS resumable ----------
const tusDir = () => path.join(os.tmpdir(), "fb-tus");
async function tus(c, req, res, parts, url) {
  let claims;
  try { claims = c.requireAuth(req, ["authenticated", "service_role"]); }
  catch (e) { return c.fail(e.status || 401, e.message); }
  fs.mkdirSync(tusDir(), { recursive: true });
  const tusHeaders = { "Tus-Resumable": "1.0.0", "Tus-Version": "1.0.0",
    "Tus-Extension": "creation,termination", ...c.cors };
  if (req.method === "POST" && parts.length === 4) {
    const length = parseInt(req.headers["upload-length"], 10);
    if (!Number.isFinite(length) || length < 0 || length > 500 * 1024 * 1024)
      return c.fail(400, "Upload-Length required (max 500MB)");
    const meta = {};
    for (const pair of String(req.headers["upload-metadata"] || "").split(",")) {
      const [k, v] = pair.trim().split(/\s+/);
      if (k) meta[k] = v ? Buffer.from(v, "base64").toString("utf8") : "";
    }
    const bucket = meta.bucketName || meta.bucket, rel = meta.objectName || meta.filename;
    if (!BUCKET_RE.test(bucket || "") || !validRel(rel || ""))
      return c.fail(400, "Upload-Metadata needs bucketName + objectName");
    const id = crypto.randomBytes(16).toString("hex");
    fs.writeFileSync(path.join(tusDir(), id + ".json"),
      JSON.stringify({ bucket, rel, length, offset: 0, owner: claims.sub || claims.role }));
    fs.writeFileSync(path.join(tusDir(), id + ".part"), "");
    res.writeHead(201, { ...tusHeaders,
      Location: "/storage/v1/upload/resumable/" + id });
    res.end();
    return true;
  }
  const id = parts[4] || "";
  if (!/^[a-f0-9]{32}$/.test(id)) return c.fail(404, "upload not found");
  const metaFile = path.join(tusDir(), id + ".json"), partFile = path.join(tusDir(), id + ".part");
  if (!fs.existsSync(metaFile)) return c.fail(404, "upload not found");
  const meta = JSON.parse(fs.readFileSync(metaFile, "utf8"));
  // Owner binding: the upload id alone was the only credential on
  // HEAD/PATCH/DELETE. Now that this route is reachable through the
  // gateway, a different authenticated user gets the same 404 as a
  // nonexistent upload (no existence leak). service_role bypasses.
  if (claims.role !== "service_role" &&
      String(meta.owner) !== String(claims.sub || claims.role))
    return c.fail(404, "upload not found");
  if (req.method === "HEAD") {
    res.writeHead(200, { ...tusHeaders, "Upload-Offset": String(meta.offset),
      "Upload-Length": String(meta.length), "Cache-Control": "no-store" });
    res.end();
    return true;
  }
  if (req.method === "DELETE") {
    fs.rmSync(metaFile, { force: true }); fs.rmSync(partFile, { force: true });
    res.writeHead(204, tusHeaders); res.end();
    return true;
  }
  if (req.method === "PATCH") {
    const offset = parseInt(req.headers["upload-offset"], 10);
    if (offset !== meta.offset) return c.fail(409, "offset mismatch");
    const body = await c.readBody(req);
    fs.appendFileSync(partFile, body);
    meta.offset += body.length;
    if (meta.offset >= meta.length) {
      const full = fsPath(c.root, meta.bucket, meta.rel);
      if (!full) return c.fail(400, "bad path");
      fs.mkdirSync(path.dirname(full), { recursive: true });
      fs.renameSync(partFile, full);
      fs.writeFileSync(full + ".owner", String(meta.owner));
      const size = fs.statSync(full).size;
      await c.db.queryReturning(
        `INSERT INTO storage.objects (bucket, path, owner, size, mime) VALUES ` +
        `(${c.db.lit(meta.bucket)}, ${c.db.lit(meta.rel)}, ${c.db.lit(String(meta.owner))}, ` +
        `${size}, 'application/octet-stream') ON CONFLICT (bucket, path) DO UPDATE SET ` +
        `size = EXCLUDED.size, updated_at = now() RETURNING id`).catch(() => []);
      fs.rmSync(metaFile, { force: true });
    } else {
      fs.writeFileSync(metaFile, JSON.stringify(meta));
    }
    res.writeHead(204, { ...tusHeaders, "Upload-Offset": String(meta.offset) });
    res.end();
    return true;
  }
  return c.fail(405, "method not allowed");
}

// ---------- S3 SigV4 ----------
function sha256hex(s) { return crypto.createHash("sha256").update(s).digest("hex"); }
function hmac(key, s) { return crypto.createHmac("sha256", key).update(s).digest(); }
function verifySigV4(c, req, url) {
  const access = c.env.FB_S3_ACCESS_KEY, secret = c.env.FB_S3_SECRET_KEY;
  if (!access || !secret) return "s3 not configured (set FB_S3_ACCESS_KEY/SECRET)";
  const auth = req.headers.authorization || "";
  const m = /Credential=([^/]+)\/(\d{8})\/([^/]+)\/s3\/aws4_request, SignedHeaders=([^,]+), Signature=([a-f0-9]+)/.exec(auth);
  if (!m || m[1] !== access) return "invalid access key";
  const [, , date, region, signedHeaders, signature] = m;
  const canonicalHeaders = signedHeaders.split(";").map((h) =>
    h + ":" + String(req.headers[h] || "").trim() + "\n").join("");
  const canonical = [req.method, url.pathname, url.search.slice(1),
    canonicalHeaders, signedHeaders,
    req.headers["x-amz-content-sha256"] || "UNSIGNED-PAYLOAD"].join("\n");
  const scope = `${date}/${region}/s3/aws4_request`;
  const toSign = ["AWS4-HMAC-SHA256", req.headers["x-amz-date"] || "", scope,
    sha256hex(canonical)].join("\n");
  const k = hmac(hmac(hmac(hmac("AWS4" + secret, date), region), "s3"), "aws4_request");
  const expected = crypto.createHmac("sha256", k).update(toSign).digest("hex");
  return crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(signature.padEnd(64, "0").slice(0, 64)))
    ? null : "signature mismatch";
}
async function s3(c, req, res, parts, url) {
  const err = verifySigV4(c, req, url);
  if (err) {
    res.writeHead(403, { "Content-Type": "application/xml", ...c.cors });
    res.end(`<?xml version="1.0"?><Error><Code>AccessDenied</Code><Message>${xmlEsc(err)}</Message></Error>`);
    return true;
  }
  const bucket = parts[3], rel = parts.slice(4).map(decodeURIComponent).join("/");
  const xml = (body) => { res.writeHead(200, { "Content-Type": "application/xml", ...c.cors }); res.end(body); return true; };
  if (!bucket) {
    const rows = await c.db.query("SELECT id, created_at FROM storage.buckets ORDER BY id");
    return xml(`<?xml version="1.0"?><ListAllMyBucketsResult><Buckets>` +
      rows.map((r) => `<Bucket><Name>${xmlEsc(r.id)}</Name><CreationDate>${r.created_at}</CreationDate></Bucket>`).join("") +
      `</Buckets></ListAllMyBucketsResult>`);
  }
  if (!BUCKET_RE.test(bucket)) return c.fail(400, "bad bucket");
  if (!rel) {
    const rows = await c.db.query(
      `SELECT path, size, updated_at FROM storage.objects WHERE bucket = ${c.db.lit(bucket)} ORDER BY path LIMIT 1000`);
    return xml(`<?xml version="1.0"?><ListBucketResult><Name>${xmlEsc(bucket)}</Name>` +
      rows.map((r) => `<Contents><Key>${xmlEsc(r.path)}</Key><Size>${r.size}</Size><LastModified>${r.updated_at}</LastModified></Contents>`).join("") +
      `</ListBucketResult>`);
  }
  if (!validRel(rel)) return c.fail(400, "bad key");
  const full = fsPath(c.root, bucket, rel);
  if (req.method === "GET" || req.method === "HEAD") {
    if (!full || !fs.existsSync(full)) {
      res.writeHead(404, { "Content-Type": "application/xml", ...c.cors });
      res.end(`<?xml version="1.0"?><Error><Code>NoSuchKey</Code></Error>`);
      return true;
    }
    const data = fs.readFileSync(full);
    res.writeHead(200, { "Content-Length": data.length, ...c.cors,
      ETag: '"' + crypto.createHash("md5").update(data).digest("hex") + '"' });
    res.end(req.method === "HEAD" ? undefined : data);
    return true;
  }
  if (req.method === "PUT") {
    const body = await c.readBody(req);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, body);
    await c.db.queryReturning(
      `INSERT INTO storage.objects (bucket, path, owner, size, mime) VALUES ` +
      `(${c.db.lit(bucket)}, ${c.db.lit(rel)}, 's3', ${body.length}, ` +
      `${c.db.lit(req.headers["content-type"] || "application/octet-stream")}) ` +
      `ON CONFLICT (bucket, path) DO UPDATE SET size = EXCLUDED.size, updated_at = now() RETURNING id`).catch(() => []);
    res.writeHead(200, { ...c.cors, ETag: '"' + crypto.createHash("md5").update(body).digest("hex") + '"' });
    res.end();
    return true;
  }
  if (req.method === "DELETE") {
    fs.rmSync(full, { force: true }); fs.rmSync(full + ".owner", { force: true });
    await c.db.queryReturning(
      `DELETE FROM storage.objects WHERE bucket = ${c.db.lit(bucket)} AND path = ${c.db.lit(rel)} RETURNING id`).catch(() => []);
    res.writeHead(204, c.cors); res.end();
    return true;
  }
  return c.fail(405, "method not allowed");
}

async function handle(req, res, parts, url, helpers) {
  const { send, readBody, requireAuth, db } = helpers;
  const env = { ...(helpers.env || {}), ...process.env };
  const c = { send, readBody, requireAuth, db, env, cors: corsHeaders(req, env),
    root: env.FB_STORAGE_ROOT || DEFAULT_ROOT,
    fail: (s, e) => { send(res, s, { ok: false, error: e }); return true; } };
  try {
    if (parts[0] === "storage" && parts[1] === "v1" && parts[2] === "render" && parts[3] === "image")
      return await renderImage(c, req, res, parts, url);
    if (parts[0] === "storage" && parts[1] === "v1" && parts[2] === "upload" && parts[3] === "resumable")
      return await tus(c, req, res, parts, url);
    if (parts[0] === "storage" && parts[1] === "v1" && parts[2] === "s3")
      return await s3(c, req, res, parts, url);
    return false;
  } catch (e) {
    if (!res.headersSent) return c.fail(500, String(e.message || e).slice(0, 300));
    return true;
  }
}

module.exports = { handle };
