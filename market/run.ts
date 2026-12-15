// VaultMarket API module (Deno, stdlib only) — FrancoBase port 8300.
//
// API-first marketplace for AI builders: sellers list datasets / prompt
// packs / skill files; buyers browse + semantic-search free, Pro $19/mo
// for unlimited downloads + API access (free = 3 downloads/month).
// Spec: ~/workspace/vaultmarket/SPEC.md.
//
// Auth model: manifest auth is "public" (core proxies without a gate);
// this module enforces per-endpoint auth itself. Public: health, browse,
// published listing, search, activity. Authenticated JWT (HS256,
// FB_JWT_SECRET, role authenticated|service_role): create/publish/
// download/me/api-keys. Owner-only: publish, draft visibility.
//
// DB: market schema is not exposed via PostgREST, so queries shell out
// to psql as francobase_app (never superuser) with strict literal
// escaping — same pattern as gateway/embedding-proxy.js. Vectors search
// and storage signing go through the core gateway (SUPABASE_URL) with a
// service_role token (SUPABASE_SERVICE_ROLE_KEY, or minted short-lived
// from FB_JWT_SECRET when unset).
//
// Env: FB_MARKET_PORT|FB_MODULE_PORT (8300), FB_JWT_SECRET,
// SUPABASE_URL (default http://127.0.0.1:8080),
// SUPABASE_SERVICE_ROLE_KEY (optional, see above), FB_PG_HOST/PORT/
// DATABASE/USER, FB_APP_DB_PASSWORD, FB_PG_BIN, PGSSLMODE,
// FB_PUBLIC_URL (external origin for download URLs; defaults to CORE_URL).
//
// Assumed schema (migration 016): market.sellers(id,display_name),
// listings(id,seller_id,title,description,sample,category,price_cents,
// status,created_at,updated_at), listing_files(id,listing_id,bucket,
// path,filename,size_bytes), subscriptions(user_id,plan,status,
// current_period_end), downloads(user_id,listing_id,created_at),
// api_keys(user_id,key_hash,name,created_at), activity(id,kind,
// actor_id,listing_id,payload,created_at).

const PORT = Number(
  Deno.env.get("FB_MARKET_PORT") ?? Deno.env.get("FB_MODULE_PORT") ?? "8300",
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
const CATEGORIES = new Set(["dataset", "prompts", "skills", "other"]);
const FREE_DOWNLOADS_PER_MONTH = 3;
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

const LISTING_COLS =
  "id, seller_id, title, description, sample_text AS sample, category, price_cents, " +
  "status, created_at, updated_at";

async function planFor(userId: string): Promise<"free" | "pro"> {
  const rows = await query<{ plan: string }>(
    `SELECT plan FROM market.subscriptions WHERE user_id = ${lit(userId)} ` +
      `AND plan = 'pro' AND status IN ('active','trialing') ` +
      `AND (current_period_end IS NULL OR current_period_end > now()) LIMIT 1`,
  );
  return rows.length ? "pro" : "free";
}
async function downloadsThisMonth(userId: string): Promise<number> {
  const rows = await query<{ n: number }>(
    `SELECT count(*)::int AS n FROM market.downloads ` +
      `WHERE user_id = ${lit(userId)} ` +
      `AND created_at >= date_trunc('month', now())`,
  );
  return Number(rows[0]?.n ?? 0);
}
async function logActivity(
  kind: string,
  actorId: string | null,
  listingId: string | null,
  payload: object = {},
): Promise<void> {
  await exec(
    `INSERT INTO market.activity (kind, actor_id, listing_id, detail) VALUES ` +
      `(${lit(kind)}, ${lit(actorId)}, ${lit(listingId)}, ` +
      `${lit(JSON.stringify(payload))}::jsonb)`,
  );
}

// ---------- handlers ----------
async function handle(
  req: Request,
  info: Deno.ServeHandlerInfo,
): Promise<Response> {
  const url = new URL(req.url);
  // Core strips the /market prefix (numeric-port route); tolerate both.
  let path = url.pathname.replace(/\/+$/, "") || "/";
  if (path === "/market") path = "/";
  else if (path.startsWith("/market/")) path = path.slice("/market".length);
  const parts = path.split("/").filter(Boolean);
  const method = req.method;

  try {
    // GET /health
    if (path === "/health" && method === "GET") {
      let db = false;
      try {
        await psql("SELECT 1");
        db = true;
      } catch { /* reported below */ }
      return send(db ? 200 : 503, {
        ok: db,
        service: "vaultmarket",
        version: VERSION,
        db,
      });
    }

    // GET /listings (public, published only)
    if (path === "/listings" && method === "GET") {
      const limit = clampInt(url.searchParams.get("limit"), 20, 1, 100);
      const offset = clampInt(url.searchParams.get("offset"), 0, 0, 100000);
      const category = url.searchParams.get("category");
      if (category !== null && !CATEGORIES.has(category)) {
        return fail(400, "invalid category");
      }
      const rows = await query(
        `SELECT ${LISTING_COLS} FROM market.listings ` +
          `WHERE status = 'published'` +
          (category ? ` AND category = ${lit(category)}` : "") +
          ` ORDER BY created_at DESC LIMIT ${num(limit)} OFFSET ${num(offset)}`,
      );
      return send(200, { ok: true, listings: rows, count: rows.length });
    }

    // POST /listings (auth; create draft)
    if (path === "/listings" && method === "POST") {
      const claims = await requireAuth(req);
      if (!claims) return fail(401, "authentication required");
      const b = await readJson(req);
      if (!b) return fail(400, "json object body required");
      const title = typeof b.title === "string" ? b.title.trim() : "";
      if (title.length < 3 || title.length > 120) {
        return fail(400, "title must be 3-120 chars");
      }
      const category = typeof b.category === "string" ? b.category : "other";
      if (!CATEGORIES.has(category)) return fail(400, "invalid category");
      const price = b.price_cents === undefined ? 0 : Number(b.price_cents);
      if (!Number.isInteger(price) || price < 0 || price > 100_000_000) {
        return fail(400, "price_cents must be an integer >= 0");
      }
      const description = typeof b.description === "string"
        ? b.description.slice(0, 20000)
        : "";
      const sample = typeof b.sample === "string" ? b.sample.slice(0, 20000) : "";
      await exec(
        `INSERT INTO market.sellers (user_id) VALUES (${lit(claims.sub)}) ` +
          `ON CONFLICT (user_id) DO NOTHING`,
      );
      const rows = await query(
        `INSERT INTO market.listings ` +
          `(seller_id, title, description, sample_text, category, price_cents, status) ` +
          `VALUES (${lit(claims.sub)}, ${lit(title)}, ${lit(description)}, ` +
          `${lit(sample)}, ${lit(category)}, ${num(price)}, 'draft') ` +
          `RETURNING ${LISTING_COLS}`,
      );
      return send(201, { ok: true, listing: rows[0] });
    }

    // POST /search (public, semantic)
    if (path === "/search" && method === "POST") {
      if (rateLimited(clientIp(req, info))) {
        return fail(429, "rate limit exceeded");
      }
      const b = await readJson(req);
      if (!b) return fail(400, "json object body required");
      const q = typeof b.query === "string" ? b.query.trim() : "";
      if (!q || q.length > 2000) return fail(400, "query (1-2000 chars) required");
      const matchCount = clampInt(
        b.match_count === undefined ? null : String(b.match_count),
        10,
        1,
        50,
      );
      const { status, json } = await corePost("/vectors/search", {
        query: q,
        match_count: matchCount,
        filter: { source_table: "market_listings" },
      });
      if (status !== 200) {
        return fail(
          status === 501 ? 501 : 502,
          String(json.error ?? "search unavailable"),
        );
      }
      const results = (json.results ?? []) as Array<Record<string, unknown>>;
      const ids = results
        .map((r) => String(r.record_id ?? ""))
        .filter((id) => UUID_RE.test(id));
      if (!ids.length) return send(200, { ok: true, results: [], count: 0 });
      const listings = await query<Record<string, unknown>>(
        `SELECT ${LISTING_COLS} FROM market.listings ` +
          `WHERE status = 'published' AND id IN (${ids.map(lit).join(",")})`,
      );
      const byId = new Map(listings.map((l) => [String(l.id), l]));
      const mapped = results
        .filter((r) => byId.has(String(r.record_id)))
        .map((r) => ({
          listing: byId.get(String(r.record_id)),
          similarity: r.similarity,
        }));
      return send(200, { ok: true, results: mapped, count: mapped.length });
    }

    // GET /me (auth)
    if (path === "/me" && method === "GET") {
      const claims = await requireAuth(req);
      if (!claims) return fail(401, "authentication required");
      const plan = await planFor(claims.sub);
      const used = await downloadsThisMonth(claims.sub);
      return send(200, {
        ok: true,
        user_id: claims.sub,
        plan,
        downloads_used_this_month: used,
        downloads_limit: plan === "pro" ? null : FREE_DOWNLOADS_PER_MONTH,
      });
    }

    // POST /api-keys (auth; mint vm_ key, hash at rest, shown once)
    if (path === "/api-keys" && method === "POST") {
      const claims = await requireAuth(req);
      if (!claims) return fail(401, "authentication required");
      const b = await readJson(req) ?? {};
      const name = typeof b.name === "string" ? b.name.slice(0, 80) : "";
      const raw = crypto.getRandomValues(new Uint8Array(16));
      const key = "vm_" +
        [...raw].map((x) => x.toString(16).padStart(2, "0")).join("");
      const hashBuf = await crypto.subtle.digest(
        "SHA-256",
        new TextEncoder().encode(key),
      );
      const hash = [...new Uint8Array(hashBuf)]
        .map((x) => x.toString(16).padStart(2, "0")).join("");
      const rows = await query(
        `INSERT INTO market.api_keys (user_id, key_hash, label) VALUES ` +
          `(${lit(claims.sub)}, ${lit(hash)}, ${lit(name)}) ` +
          `RETURNING id, label AS name, created_at`,
      );
      return send(201, { ok: true, api_key: key, key_record: rows[0] });
    }

    // GET /activity (public)
    if (path === "/activity" && method === "GET") {
      const limit = clampInt(url.searchParams.get("limit"), 20, 1, 100);
      const rows = await query(
        `SELECT id, kind, actor_id, listing_id, detail AS payload, created_at ` +
          `FROM market.activity ORDER BY created_at DESC LIMIT ${num(limit)}`,
      );
      return send(200, { ok: true, activity: rows, count: rows.length });
    }

    // /listings/:id[/publish|/download]
    if (parts[0] === "listings" && parts.length >= 2) {
      const id = parts[1];
      if (!UUID_RE.test(id)) return fail(404, "listing not found");

      // GET /listings/:id
      if (parts.length === 2 && method === "GET") {
        const rows = await query<Record<string, unknown>>(
          `SELECT ${LISTING_COLS} FROM market.listings WHERE id = ${lit(id)}`,
        );
        const listing = rows[0];
        if (!listing) return fail(404, "listing not found");
        if (listing.status !== "published") {
          const claims = await optionalAuth(req);
          if (!claims || claims.sub !== String(listing.seller_id)) {
            return fail(404, "listing not found");
          }
        }
        return send(200, { ok: true, listing });
      }

      // POST /listings/:id/publish (auth, owner)
      if (parts.length === 3 && parts[2] === "publish" && method === "POST") {
        const claims = await requireAuth(req);
        if (!claims) return fail(401, "authentication required");
        const rows = await query<Record<string, unknown>>(
          `SELECT ${LISTING_COLS} FROM market.listings WHERE id = ${lit(id)}`,
        );
        const listing = rows[0];
        if (!listing) return fail(404, "listing not found");
        if (String(listing.seller_id) !== claims.sub) {
          return fail(403, "not the listing owner");
        }
        const updated = await query(
          `UPDATE market.listings SET status = 'published', updated_at = now() ` +
            `WHERE id = ${lit(id)} RETURNING ${LISTING_COLS}`,
        );
        const content = [listing.title, listing.description, listing.sample]
          .filter((s) => typeof s === "string" && s.trim())
          .join("\n\n")
          .slice(0, 100000);
        await exec(
          `INSERT INTO vectors.pending (source_table, record_id, content) VALUES ` +
            `('market_listings', ${lit(id)}, ${lit(content)}) ` +
            `ON CONFLICT (source_table, record_id) DO UPDATE SET ` +
            `content = EXCLUDED.content, status = 'pending', attempts = 0, ` +
            `last_error = NULL, created_at = now()`,
        );
        await logActivity("listing_published", claims.sub, id, {
          title: listing.title,
          category: listing.category,
        });
        return send(200, {
          ok: true,
          listing: updated[0],
          queued_for_embedding: true,
        });
      }

      // POST /listings/:id/download (auth; metered; signed URL)
      if (parts.length === 3 && parts[2] === "download" && method === "POST") {
        if (rateLimited(clientIp(req, info))) {
          return fail(429, "rate limit exceeded");
        }
        const claims = await requireAuth(req);
        if (!claims) return fail(401, "authentication required");
        const rows = await query<Record<string, unknown>>(
          `SELECT ${LISTING_COLS} FROM market.listings WHERE id = ${lit(id)}`,
        );
        const listing = rows[0];
        if (!listing) return fail(404, "listing not found");
        const isOwner = String(listing.seller_id) === claims.sub;
        if (listing.status !== "published" && !isOwner) {
          return fail(404, "listing not found");
        }
        const plan = await planFor(claims.sub);
        const used = await downloadsThisMonth(claims.sub);
        if (plan !== "pro" && used >= FREE_DOWNLOADS_PER_MONTH) {
          return fail(402, "free plan download limit reached (3/month)", {
            upgrade: true,
            plan,
            downloads_used_this_month: used,
          });
        }
        const files = await query<Record<string, unknown>>(
          `SELECT id, 'market' AS bucket, storage_path AS path, filename FROM market.listing_files ` +
            `WHERE listing_id = ${lit(id)} ORDER BY created_at ASC LIMIT 1`,
        );
        if (!files.length) {
          return fail(409, "listing has no downloadable file attached");
        }
        const file = files[0];
        const bucket = String(file.bucket || "market");
        const objectPath = String(file.path).split("/").map(encodeURIComponent)
          .join("/");
        const { status, json } = await corePost(
          `/storage/v1/object/sign/${encodeURIComponent(bucket)}/${objectPath}`,
          { expiresIn: 3600 },
        );
        if (status !== 200 || typeof json.signedURL !== "string") {
          return fail(502, String(json.error ?? "could not sign download URL"));
        }
        await exec(
          `INSERT INTO market.downloads (user_id, listing_id) VALUES ` +
            `(${lit(claims.sub)}, ${lit(id)})`,
        );
        await logActivity("download", claims.sub, id, {
          title: listing.title,
        });
        return send(200, {
          ok: true,
          download_url: `${PUBLIC_URL}/storage/v1${json.signedURL}`,
          filename: file.filename ?? null,
          expires_in: 3600,
          plan,
          downloads_used_this_month: used + 1,
        });
      }
      // PATCH /listings/:id (auth, owner; edit fields, re-embed if live)
      if (parts.length === 2 && method === "PATCH") {
        const claims = await requireAuth(req);
        if (!claims) return fail(401, "authentication required");
        const rows = await query<Record<string, unknown>>(
          `SELECT ${LISTING_COLS} FROM market.listings WHERE id = ${lit(id)}`,
        );
        const listing = rows[0];
        if (!listing) return fail(404, "listing not found");
        if (String(listing.seller_id) !== claims.sub) {
          return fail(403, "not the listing owner");
        }
        const b = await readJson(req) ?? {};
        const sets: string[] = [];
        if (typeof b.title === "string") {
          const t = b.title.trim();
          if (t.length < 3 || t.length > 120) return fail(400, "title must be 3-120 characters");
          sets.push(`title = ${lit(t)}`);
        }
        if (typeof b.description === "string") sets.push(`description = ${lit(b.description.slice(0, 5000))}`);
        if (typeof b.sample === "string") sets.push(`sample_text = ${lit(b.sample.slice(0, 20000))}`);
        if (typeof b.category === "string") {
          if (!["dataset", "prompts", "skills", "other"].includes(b.category)) return fail(400, "bad category");
          sets.push(`category = ${lit(b.category)}`);
        }
        if (b.price_cents !== undefined) {
          const p = Number(b.price_cents);
          if (!Number.isInteger(p) || p < 0) return fail(400, "price_cents must be a non-negative integer");
          sets.push(`price_cents = ${num(p)}`);
        }
        if (!sets.length) return fail(400, "no editable fields provided");
        const updated = await query<Record<string, unknown>>(
          `UPDATE market.listings SET ${sets.join(", ")}, updated_at = now() ` +
            `WHERE id = ${lit(id)} RETURNING ${LISTING_COLS}`,
        );
        const u = updated[0];
        if (u && u.status === "published") {
          const content = [u.title, u.description, u.sample]
            .filter((s) => typeof s === "string" && s.trim())
            .join("\n\n").slice(0, 100000);
          await exec(
            `INSERT INTO vectors.pending (source_table, record_id, content) VALUES ` +
              `('market_listings', ${lit(id)}, ${lit(content)}) ` +
              `ON CONFLICT (source_table, record_id) DO UPDATE SET ` +
              `content = EXCLUDED.content, status = 'pending', attempts = 0, ` +
              `last_error = NULL, created_at = now()`,
          );
        }
        return send(200, { ok: true, listing: u });
      }

      // DELETE /listings/:id (auth, owner; removes listing + vectors)
      if (parts.length === 2 && method === "DELETE") {
        const claims = await requireAuth(req);
        if (!claims) return fail(401, "authentication required");
        const rows = await query<Record<string, unknown>>(
          `SELECT seller_id FROM market.listings WHERE id = ${lit(id)}`,
        );
        if (!rows.length) return fail(404, "listing not found");
        if (String(rows[0].seller_id) !== claims.sub) {
          return fail(403, "not the listing owner");
        }
        await exec(`DELETE FROM vectors.docs WHERE source_table = 'market_listings' AND record_id = ${lit(id)}`);
        await exec(`DELETE FROM vectors.pending WHERE source_table = 'market_listings' AND record_id = ${lit(id)}`);
        await exec(`DELETE FROM market.listings WHERE id = ${lit(id)}`);
        await logActivity("listing_deleted", claims.sub, id, {});
        return send(200, { ok: true, deleted: id });
      }

      // POST /listings/:id/files (auth, owner; base64 upload to storage)
      if (parts.length === 3 && parts[2] === "files" && method === "POST") {
        const claims = await requireAuth(req);
        if (!claims) return fail(401, "authentication required");
        const rows = await query<Record<string, unknown>>(
          `SELECT seller_id FROM market.listings WHERE id = ${lit(id)}`,
        );
        if (!rows.length) return fail(404, "listing not found");
        if (String(rows[0].seller_id) !== claims.sub) {
          return fail(403, "not the listing owner");
        }
        const b = await readJson(req) ?? {};
        const rawName = typeof b.filename === "string" ? b.filename : "";
        const filename = rawName.replace(/[^A-Za-z0-9._-]/g, "_").slice(0, 120);
        if (!filename || filename.startsWith(".")) return fail(400, "filename required");
        if (typeof b.content_base64 !== "string" || !b.content_base64) {
          return fail(400, "content_base64 required");
        }
        let bytes: Uint8Array;
        try {
          bytes = Uint8Array.from(atob(b.content_base64), (c) => c.charCodeAt(0));
        } catch {
          return fail(400, "content_base64 is not valid base64");
        }
        if (bytes.length === 0) return fail(400, "file is empty");
        if (bytes.length > 25 * 1024 * 1024) return fail(413, "file exceeds 25MB limit");
        const mime = typeof b.mime === "string" ? b.mime.slice(0, 120) : "application/octet-stream";
        const storagePath = `${id}/${filename}`;
        const up = await fetch(
          `${CORE_URL}/storage/v1/object/market/${id}/${encodeURIComponent(filename)}`,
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
        const inserted = await query(
          `INSERT INTO market.listing_files (listing_id, storage_path, filename, size_bytes, mime) VALUES ` +
            `(${lit(id)}, ${lit(storagePath)}, ${lit(filename)}, ${num(bytes.length)}, ${lit(mime)}) ` +
            `RETURNING id, filename, size_bytes, mime, created_at`,
        );
        await logActivity("file_attached", claims.sub, id, { filename, size_bytes: bytes.length });
        return send(201, { ok: true, file: inserted[0] });
      }
    }

    return fail(404, "unknown market route");
  } catch (e) {
    console.error("[market]", e instanceof Error ? e.message : e);
    return fail(500, "internal error");
  }
}

Deno.serve({ hostname: "127.0.0.1", port: PORT }, handle);
console.log(`[market] vaultmarket v${VERSION} listening on 127.0.0.1:${PORT}`);
