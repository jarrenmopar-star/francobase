// FrancoBase demo tools module (Deno, stdlib only) — port 8400.
// Five public tools proving distinct FrancoBase features:
//   Semantic Notes (pgvector), Live Poll (realtime+DB), File Drop
//   (storage signed URLs), Guestbook (auth+RLS), JSON Bin (REST).
// Manifest auth is "public"; per-endpoint auth enforced here (only
// guestbook POST requires a JWT). DB via psql as francobase_app with
// strict literal escaping (market pattern). Vectors/storage/realtime
// go through the core gateway with a service_role token.
// Env: FB_TOOLS_PORT|FB_MODULE_PORT (8400), FB_JWT_SECRET,
// SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY (optional), FB_PG_*,
// FB_APP_DB_PASSWORD, FB_PG_BIN, PGSSLMODE, FB_PUBLIC_URL.

const PORT = Number(
  Deno.env.get("FB_TOOLS_PORT") ?? Deno.env.get("FB_MODULE_PORT") ?? "8400",
);
const JWT_SECRET = Deno.env.get("FB_JWT_SECRET") ?? "";
const CORE_URL = (Deno.env.get("SUPABASE_URL") ?? "http://127.0.0.1:8080")
  .replace(/\/$/, "");
// Public base for URLs handed to buyers. CORE_URL is the internal gateway
// (127.0.0.1 in the Render container / on the VM) — returning it in
// download_url gave customers a localhost link. FB_PUBLIC_URL (or Render's
// RENDER_EXTERNAL_URL) is the externally reachable origin.
const PUBLIC_URL = (Deno.env.get("FB_PUBLIC_URL") ??
  Deno.env.get("RENDER_EXTERNAL_URL") ?? CORE_URL).replace(/\/$/, "");
const SERVICE_KEY_ENV = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") ?? "";
const PG_HOST = Deno.env.get("FB_PG_HOST") ?? "127.0.0.1";
const PG_PORT = Deno.env.get("FB_PG_PORT") ?? "5432";
const PG_DB = Deno.env.get("FB_PG_DATABASE") ?? "francobase";
const PG_USER = Deno.env.get("FB_PG_USER") ?? "francobase_app";
const PGSSLMODE = Deno.env.get("PGSSLMODE") ??
  Deno.env.get("FB_PG_SSLMODE") ?? "prefer";
const VERSION = "0.1.0";
const UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

// ---------- psql ----------
function resolvePsql(): string {
  const cands: string[] = [];
  if (Deno.env.get("FB_PG_BIN")) cands.push(Deno.env.get("FB_PG_BIN")!);
  for (const d of ["/usr/lib/postgresql"]) {
    try {
      for (const v of Deno.readDirSync(d)) {
        if (v.isDirectory) cands.push(`${d}/${v.name}/bin`);
      }
    } catch { /* ignore */ }
  }
  cands.push("/usr/local/bin", "/usr/bin");
  for (const dir of cands) {
    try {
      Deno.statSync(`${dir}/psql`);
      return `${dir}/psql`;
    } catch { /* next */ }
  }
  return "psql";
}
const PSQL = resolvePsql();
const CONN = `host=${PG_HOST} port=${PG_PORT} user=${PG_USER} ` +
  `dbname=${PG_DB} sslmode=${PGSSLMODE}`;

// Strict SQL literal: single-quote doubling, NUL rejected. Numbers go
// through num() (integers only). Identifiers are never user input.
function lit(v: unknown): string {
  if (v === null || v === undefined) return "NULL";
  const s = String(v);
  if (s.includes("\0")) throw new Error("invalid string");
  return "'" + s.replace(/'/g, "''") + "'";
}
function num(v: unknown): string {
  const n = Number(v);
  if (!Number.isInteger(n)) throw new Error("invalid integer");
  return String(n);
}

async function psql(sql: string): Promise<string> {
  const cmd = new Deno.Command(PSQL, {
    args: [CONN, "-t", "-A", "-v", "ON_ERROR_STOP=1", "-c", sql],
    env: { PGPASSWORD: Deno.env.get("FB_APP_DB_PASSWORD") ?? "" },
    stdout: "piped",
    stderr: "piped",
  });
  const out = await cmd.output();
  if (!out.success) {
    throw new Error(
      "psql failed: " + new TextDecoder().decode(out.stderr).trim().slice(0, 300),
    );
  }
  return new TextDecoder().decode(out.stdout).trim();
}

// Query returning rows as objects (json_agg pattern; [] when empty).
async function query<T = Record<string, unknown>>(sql: string): Promise<T[]> {
  // Writes with RETURNING must ride in a CTE — a bare INSERT inside
  // FROM (...) is a syntax error (found in integration test Dec 6).
  const wrapped = /^\s*(INSERT|UPDATE|DELETE)\b/i.test(sql)
    ? `WITH t AS (${sql}) SELECT COALESCE(json_agg(row_to_json(t)), '[]'::json) FROM t`
    : `SELECT COALESCE(json_agg(row_to_json(t)), '[]'::json) FROM (${sql}) t`;
  const out = await psql(wrapped);
  return JSON.parse(out || "[]") as T[];
}
async function exec(sql: string): Promise<void> {
  await psql(sql);
}

// ---------- JWT (HS256, WebCrypto — same as realtime module) ----------
function b64urlDecode(s: string): Uint8Array {
  return Uint8Array.from(
    atob(s.replace(/-/g, "+").replace(/_/g, "/")),
    (c) => c.charCodeAt(0),
  );
}
function b64urlEncode(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes))
    .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
async function verifyJwt(
  token: string,
): Promise<Record<string, unknown> | null> {
  try {
    const parts = token.split(".");
    if (parts.length !== 3 || !JWT_SECRET) return null;
    const key = await crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(JWT_SECRET),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["verify"],
    );
    const ok = await crypto.subtle.verify(
      "HMAC",
      key,
      b64urlDecode(parts[2]) as BufferSource,
      new TextEncoder().encode(parts[0] + "." + parts[1]),
    );
    if (!ok) return null;
    const payload = JSON.parse(new TextDecoder().decode(b64urlDecode(parts[1])));
    if (payload.exp && Math.floor(Date.now() / 1000) > payload.exp) return null;
    return payload as Record<string, unknown>;
  } catch {
    return null;
  }
}

// Service token for core calls: env key if set, else mint a 5-min
// service_role JWT from the shared secret (module already holds it).
let cachedServiceToken = "";
let cachedServiceExp = 0;
async function serviceToken(): Promise<string> {
  if (SERVICE_KEY_ENV) return SERVICE_KEY_ENV;
  const now = Math.floor(Date.now() / 1000);
  if (cachedServiceToken && cachedServiceExp - now > 30) {
    return cachedServiceToken;
  }
  const enc = new TextEncoder();
  const head = b64urlEncode(enc.encode(JSON.stringify({ alg: "HS256", typ: "JWT" })));
  const body = b64urlEncode(enc.encode(JSON.stringify({
    sub: "00000000-0000-0000-0000-000000000000",
    role: "service_role",
    aud: "authenticated",
    iat: now,
    exp: now + 300,
  })));
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(JWT_SECRET),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = new Uint8Array(
    await crypto.subtle.sign("HMAC", key, enc.encode(head + "." + body)),
  );
  cachedServiceToken = `${head}.${body}.${b64urlEncode(sig)}`;
  cachedServiceExp = now + 300;
  return cachedServiceToken;
}

type Claims = { sub: string; role: string };
async function requireAuth(req: Request): Promise<Claims | null> {
  const m = (req.headers.get("authorization") ?? "").match(/^Bearer\s+(.+)$/i);
  if (!m) return null;
  const p = await verifyJwt(m[1].trim());
  if (!p) return null;
  const role = String(p.role ?? "");
  if (role !== "authenticated" && role !== "service_role") return null;
  if (typeof p.sub !== "string" || !UUID_RE.test(p.sub)) return null;
  return { sub: p.sub, role };
}
// Optional auth for public endpoints that widen for the owner.
async function optionalAuth(req: Request): Promise<Claims | null> {
  return await requireAuth(req);
}

// ---------- helpers ----------
function send(status: number, obj: unknown): Response {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "content-type": "application/json" },
  });
}
const fail = (status: number, error: string, extra: object = {}) =>
  send(status, { ok: false, error, ...extra });

async function readJson(req: Request): Promise<Record<string, unknown> | null> {
  try {
    const text = await req.text();
    if (text.length > 8 * 1024 * 1024) return null;
    if (!text) return {};
    const j = JSON.parse(text);
    return j && typeof j === "object" && !Array.isArray(j) ? j : null;
  } catch {
    return null;
  }
}
function clampInt(v: string | null, dflt: number, min: number, max: number) {
  const n = Number(v);
  if (!Number.isFinite(n)) return dflt;
  return Math.min(max, Math.max(min, Math.floor(n)));
}

// In-memory per-IP rate limit for search/download: 60/min.
const rateHits = new Map<string, number[]>();
function rateLimited(ip: string): boolean {
  const now = Date.now();
  const hits = (rateHits.get(ip) ?? []).filter((t) => now - t < 60_000);
  hits.push(now);
  rateHits.set(ip, hits);
  if (rateHits.size > 10000) rateHits.clear();
  return hits.length > 60;
}
function clientIp(req: Request, info: Deno.ServeHandlerInfo): string {
  const xff = req.headers.get("x-forwarded-for");
  if (xff) return xff.split(",")[0].trim();
  const addr = info.remoteAddr as Deno.NetAddr;
  return addr.hostname ?? "unknown";
}

async function corePost(path: string, body: unknown): Promise<{
  status: number;
  json: Record<string, unknown>;
}> {
  const res = await fetch(CORE_URL + path, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      authorization: "Bearer " + (await serviceToken()),
    },
    body: JSON.stringify(body),
  });
  const json = await res.json().catch(() => ({})) as Record<string, unknown>;
  return { status: res.status, json };
}

// ---------- handlers ----------
const POLL_COLS = "id, question, options, votes, created_at";

async function handle(
  req: Request,
  info: Deno.ServeHandlerInfo,
): Promise<Response> {
  const url = new URL(req.url);
  // Core strips the /tools prefix (numeric-port route); tolerate both.
  let path = url.pathname.replace(/\/+$/, "") || "/";
  if (path === "/tools") path = "/";
  else if (path.startsWith("/tools/")) path = path.slice("/tools".length);
  const parts = path.split("/").filter(Boolean);
  const method = req.method;
  const ip = clientIp(req, info);

  try {
    if (path === "/health" && method === "GET") {
      let db = false;
      try { await psql("SELECT 1 FROM tools.notes LIMIT 1"); db = true; }
      catch { /* reported below */ }
      return send(db ? 200 : 503, { ok: db, service: "tools", version: VERSION, db });
    }

    // ----- 1. Semantic Notes (vectors) -----
    if (path === "/notes" && method === "POST") {
      if (rateLimited(ip)) return fail(429, "rate limit exceeded");
      const b = await readJson(req);
      if (!b) return fail(400, "json object body required");
      const text = typeof b.text === "string" ? b.text.trim() : "";
      if (!text || text.length > 2000) return fail(400, "text (1-2000 chars) required");
      const rows = await query(
        `INSERT INTO tools.notes (text) VALUES (${lit(text)}) RETURNING id, text, created_at`,
      );
      const note = rows[0];
      await exec(
        `INSERT INTO vectors.pending (source_table, record_id, content) VALUES ` +
          `('tool_notes', ${lit(note.id)}, ${lit(text)}) ` +
          `ON CONFLICT (source_table, record_id) DO UPDATE SET ` +
          `content = EXCLUDED.content, status = 'pending', attempts = 0, ` +
          `last_error = NULL, created_at = now()`,
      );
      return send(201, { ok: true, note, queued_for_embedding: true });
    }
    if (path === "/notes" && method === "GET") {
      const limit = clampInt(url.searchParams.get("limit"), 20, 1, 50);
      const rows = await query(
        `SELECT id, text, created_at FROM tools.notes ORDER BY created_at DESC LIMIT ${num(limit)}`,
      );
      return send(200, { ok: true, notes: rows, count: rows.length });
    }
    if (path === "/notes/search" && method === "POST") {
      if (rateLimited(ip)) return fail(429, "rate limit exceeded");
      const b = await readJson(req);
      if (!b) return fail(400, "json object body required");
      const q = typeof b.query === "string" ? b.query.trim() : "";
      if (!q || q.length > 2000) return fail(400, "query (1-2000 chars) required");
      const matchCount = clampInt(
        b.match_count === undefined ? null : String(b.match_count), 10, 1, 50);
      const { status, json } = await corePost("/vectors/search", {
        query: q, match_count: matchCount, filter: { source_table: "tool_notes" },
      });
      if (status !== 200) {
        return fail(status === 501 ? 501 : 502,
          String(json.error ?? "search unavailable"));
      }
      const results = (json.results ?? []) as Array<Record<string, unknown>>;
      const ids = results.map((r) => String(r.record_id ?? ""))
        .filter((id) => UUID_RE.test(id));
      if (!ids.length) return send(200, { ok: true, results: [], count: 0 });
      const notes = await query<Record<string, unknown>>(
        `SELECT id, text, created_at FROM tools.notes WHERE id IN (${ids.map(lit).join(",")})`,
      );
      const byId = new Map(notes.map((n) => [String(n.id), n]));
      const mapped = results.filter((r) => byId.has(String(r.record_id)))
        .map((r) => ({ note: byId.get(String(r.record_id)), similarity: r.similarity }));
      return send(200, { ok: true, results: mapped, count: mapped.length });
    }

    // ----- 2. Live Poll (realtime + DB) -----
    if (path === "/polls" && method === "POST") {
      if (rateLimited(ip)) return fail(429, "rate limit exceeded");
      const b = await readJson(req);
      if (!b) return fail(400, "json object body required");
      const question = typeof b.question === "string" ? b.question.trim() : "";
      if (!question || question.length > 300) {
        return fail(400, "question (1-300 chars) required");
      }
      const rawOpts = Array.isArray(b.options) ? b.options : [];
      const options = rawOpts.map((o) => typeof o === "string" ? o.trim() : "")
        .filter((o) => o.length > 0 && o.length <= 120);
      if (options.length < 2 || options.length > 6 ||
          options.length !== rawOpts.length ||
          new Set(options).size !== options.length) {
        return fail(400, "options must be 2-6 non-empty strings (<=120 chars)");
      }
      const votes = options.map(() => 0);
      const rows = await query(
        `INSERT INTO tools.polls (question, options, votes) VALUES ` +
          `(${lit(question)}, ${lit(JSON.stringify(options))}::jsonb, ` +
          `${lit(JSON.stringify(votes))}::jsonb) RETURNING ${POLL_COLS}`,
      );
      return send(201, { ok: true, poll: rows[0] });
    }
    if (parts[0] === "polls" && parts.length === 2 && method === "GET") {
      const id = parts[1];
      if (!UUID_RE.test(id)) return fail(400, "invalid poll id");
      const rows = await query(
        `SELECT ${POLL_COLS} FROM tools.polls WHERE id = ${lit(id)}`);
      if (!rows.length) return fail(404, "poll not found");
      return send(200, { ok: true, poll: rows[0] });
    }
    if (parts[0] === "polls" && parts.length === 3 && parts[2] === "vote" &&
        method === "POST") {
      if (rateLimited(ip)) return fail(429, "rate limit exceeded");
      const id = parts[1];
      if (!UUID_RE.test(id)) return fail(400, "invalid poll id");
      const b = await readJson(req);
      if (!b) return fail(400, "json object body required");
      const idx = Number(b.option_index);
      if (!Number.isInteger(idx) || idx < 0 || idx > 5) {
        return fail(400, "option_index must be an integer 0-5");
      }
      // Atomic increment; the jsonb_array_length guard makes an
      // out-of-range index a no-op rowcount 0 instead of corrupting votes.
      const rows = await query(
        `UPDATE tools.polls SET votes = jsonb_set(votes, ARRAY[${num(idx)}::text], ` +
          `to_jsonb(COALESCE((votes->>${num(idx)})::int, 0) + 1)) ` +
          `WHERE id = ${lit(id)} AND ${num(idx)} < jsonb_array_length(options) ` +
          `RETURNING ${POLL_COLS}`,
      );
      if (!rows.length) {
        const exists = await query(
          `SELECT id FROM tools.polls WHERE id = ${lit(id)}`);
        return exists.length
          ? fail(400, "option_index out of range")
          : fail(404, "poll not found");
      }
      const poll = rows[0];
      // Realtime broadcast (best-effort: vote already persisted).
      let broadcast = false;
      try {
        const { status } = await corePost("/realtime/v1/api/broadcast", {
          messages: [{
            topic: `poll:${id}`, event: "vote",
            payload: { poll_id: id, votes: poll.votes },
          }],
        });
        broadcast = status === 202;
      } catch { /* polling fallback covers it */ }
      return send(200, { ok: true, poll, broadcast });
    }

    // ----- 3. File Drop (storage) -----
    if (path === "/drops" && method === "POST") {
      if (rateLimited(ip)) return fail(429, "rate limit exceeded");
      const b = await readJson(req);
      if (!b) return fail(400, "json object body required");
      const rawName = typeof b.filename === "string" ? b.filename : "";
      const filename = rawName.replace(/[^A-Za-z0-9._-]/g, "_").slice(0, 120);
      if (!filename || filename.startsWith(".")) return fail(400, "filename required");
      if (typeof b.content_base64 !== "string" || !b.content_base64) {
        return fail(400, "content_base64 required");
      }
      // Reject oversize before decoding: base64 expands ~4/3.
      if (b.content_base64.length > Math.ceil(5 * 1024 * 1024 * 4 / 3) + 4) {
        return fail(413, "file exceeds 5MB limit");
      }
      let bytes: Uint8Array;
      try {
        bytes = Uint8Array.from(atob(b.content_base64), (c) => c.charCodeAt(0));
      } catch { return fail(400, "content_base64 is not valid base64"); }
      if (bytes.length === 0) return fail(400, "file is empty");
      if (bytes.length > 5 * 1024 * 1024) return fail(413, "file exceeds 5MB limit");
      const mime = typeof b.mime === "string" && b.mime.length <= 120
        ? b.mime : "application/octet-stream";
      const dropId = crypto.randomUUID();
      const storagePath = `${dropId}/${filename}`;
      const up = await fetch(
        `${CORE_URL}/storage/v1/object/drops/${dropId}/${encodeURIComponent(filename)}`,
        {
          method: "POST",
          headers: {
            "content-type": mime,
            authorization: `Bearer ${await serviceToken()}`,
            "x-upsert": "true",
          },
          body: bytes.buffer as ArrayBuffer,
        },
      );
      if (up.status < 200 || up.status >= 300) {
        const t = await up.text().catch(() => "");
        return fail(502, `storage upload failed (${up.status}): ${t.slice(0, 160)}`);
      }
      await exec(
        `INSERT INTO tools.drops (id, filename, storage_path, size_bytes, mime) VALUES ` +
          `(${lit(dropId)}, ${lit(filename)}, ${lit(storagePath)}, ` +
          `${num(bytes.length)}, ${lit(mime)})`,
      );
      const objectPath = storagePath.split("/").map(encodeURIComponent).join("/");
      const { status, json } = await corePost(
        `/storage/v1/object/sign/drops/${objectPath}`, { expiresIn: 3600 });
      if (status !== 200 || typeof json.signedURL !== "string") {
        return fail(502, String(json.error ?? "could not sign download URL"));
      }
      return send(201, {
        ok: true, id: dropId, filename, size_bytes: bytes.length,
        download_url: `${PUBLIC_URL}/storage/v1${json.signedURL}`,
        expires_in: 3600,
      });
    }

    // ----- 4. Guestbook (auth + RLS) -----
    if (path === "/guestbook" && method === "GET") {
      const rows = await query(
        `SELECT id, name, message, created_at FROM tools.guestbook ` +
          `ORDER BY created_at DESC LIMIT 50`);
      return send(200, { ok: true, entries: rows, count: rows.length });
    }
    if (path === "/guestbook" && method === "POST") {
      if (rateLimited(ip)) return fail(429, "rate limit exceeded");
      const claims = await requireAuth(req);
      if (!claims) return fail(401, "authentication required");
      const b = await readJson(req);
      if (!b) return fail(400, "json object body required");
      const name = typeof b.name === "string" ? b.name.trim() : "";
      const message = typeof b.message === "string" ? b.message.trim() : "";
      if (!name || name.length > 80) return fail(400, "name (1-80 chars) required");
      if (!message || message.length > 500) {
        return fail(400, "message (1-500 chars) required");
      }
      const rows = await query(
        `INSERT INTO tools.guestbook (user_id, name, message) VALUES ` +
          `(${lit(claims.sub)}, ${lit(name)}, ${lit(message)}) ` +
          `RETURNING id, name, message, created_at`,
      );
      return send(201, { ok: true, entry: rows[0] });
    }

    // ----- 5. JSON Bin (REST) -----
    if (path === "/bins" && method === "POST") {
      if (rateLimited(ip)) return fail(429, "rate limit exceeded");
      const b = await readJson(req);
      if (!b || !("data" in b)) return fail(400, "data field required");
      const serialized = JSON.stringify(b.data);
      if (serialized === undefined) return fail(400, "data must be JSON");
      if (serialized.length > 64 * 1024) return fail(413, "data exceeds 64KB limit");
      const rows = await query(
        `INSERT INTO tools.bins (data) VALUES (${lit(serialized)}::jsonb) ` +
          `RETURNING id, created_at`,
      );
      const id = String(rows[0].id);
      return send(201, {
        ok: true, id, url: `${PUBLIC_URL}/tools/bins/${id}`,
        created_at: rows[0].created_at,
      });
    }
    if (parts[0] === "bins" && parts.length === 2 && method === "GET") {
      const id = parts[1];
      if (!UUID_RE.test(id)) return fail(400, "invalid bin id");
      const rows = await query(
        `SELECT id, data, created_at FROM tools.bins WHERE id = ${lit(id)}`);
      if (!rows.length) return fail(404, "bin not found");
      return send(200, { ok: true, bin: rows[0] });
    }

    return fail(404, "unknown tools route");
  } catch (e) {
    console.error("[tools]", e instanceof Error ? e.message : e);
    return fail(500, "internal error");
  }
}

Deno.serve({ hostname: "127.0.0.1", port: PORT }, handle);
console.log(`[tools] francobase demo tools v${VERSION} listening on 127.0.0.1:${PORT}`);
