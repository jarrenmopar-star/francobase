// FrancoBase core — Postgres access via the psql CLI (no driver dep).
// Every query is wrapped to return JSON so callers never parse psql tables.
// Values are escaped with the lit() literal helper ('' doubling) — safe for
// string literals. Numbers pass through Number(). Never interpolate raw input.
//
// CONNECTION POOL (2026-12-06): psql() now runs on a pool of long-lived
// psql coprocess sessions instead of spawning a fresh psql per query
// (3-5 spawns per API request before). Node stdlib only. Semantics are
// preserved exactly:
//   * Each pooled request is framed as
//       BEGIN; <sql>; SELECT '<sentinel>'; COMMIT; DISCARD ALL;
//       SELECT '<marker>';
//     in ONE stdin write. The BEGIN/COMMIT wrapper reproduces the old
//     `psql -c "<multi-statement>"` implicit-transaction atomicity
//     (all-or-nothing, stop at first error). The sentinel proves the
//     whole unit succeeded: on any error the transaction aborts, the
//     sentinel SELECT is ignored by Postgres, COMMIT prints ROLLBACK,
//     and the missing sentinel is the in-band error signal (stderr
//     supplies the message). DISCARD ALL is the pool reset — it clears
//     SET ROLE / session GUCs (incl. request.jwt.claims), temp tables,
//     prepared statements, LISTENs and session advisory locks, so no
//     state can leak into the next request on the same session (the
//     same reset PgBouncer/PostgREST rely on). queryAs already runs
//     BEGIN; SET LOCAL ROLE ...; COMMIT — SET LOCAL + claims die at
//     COMMIT, and DISCARD ALL runs after it as a second belt.
//   * Output tags we added (BEGIN / sentinel / COMMIT / DISCARD ALL /
//     marker) are stripped, so callers see byte-identical stdout to
//     the spawn path, command tags included.
//   * SQL that cannot run inside a transaction block (VACUUM, CREATE
//     DATABASE, CREATE INDEX CONCURRENTLY, DISCARD, LISTEN, COPY, ...),
//     SQL that manages its own transaction (leading BEGIN / COMMIT /
//     ROLLBACK anywhere — e.g. schema-diff migrations), and psql
//     meta-commands fall back to the original spawn-per-query path.
//     False positives in that detection are harmless (spawn is correct,
//     just slower); the patterns err on the side of spawning.
//   * FB_PG_POOL=0 forces the spawn path for everything. Any pool
//     init failure falls back to spawn for that request and logs once.
//   * Sessions idle > FB_PG_POOL_IDLE_MS (default 30s) are closed so a
//     remote DB (Neon) can scale to zero — an idle pooled connection
//     would otherwise hold its compute awake and burn the free quota.
//     A session idle >2s is pinged before reuse; a dead ping respawns
//     the session BEFORE the real query is sent (safe to retry).
//   * Idle sessions are unref'd so short-lived processes (workers
//     --once) still exit; psql sees stdin EOF and exits with us.
const { execFile, spawn } = require("child_process");
const crypto = require("crypto");

// Memoized: loadEnv() re-read + re-parsed the .env file on EVERY psql()
// call. Values are fixed at boot (rotate-keys restarts the core, so a
// fresh process re-reads) — parse once, reuse forever. Process env wins
// over the file for FB_/SUPABASE_/PG* keys, so the Render deployment
// needs no .env file at all (same contract as the neon-render copy).
let ENV_CACHE = null;
function loadEnv() {
  if (ENV_CACHE) return ENV_CACHE;
  const fs = require("fs");
  const env = {};
  const path = require("path");
  const envFile = path.join(__dirname, "..", "..", ".env");
  if (fs.existsSync(envFile)) {
    for (const line of fs.readFileSync(envFile, "utf8").split("\n")) {
      const m = line.match(/^\s*([A-Z0-9_]+)=(.*)\s*$/);
      if (m && !line.trim().startsWith("#")) env[m[1]] = m[2];
    }
  }
  for (const [k, v] of Object.entries(process.env)) {
    if (/^(FB_|SUPABASE_|PG)/.test(k) && v !== undefined) env[k] = v;
  }
  ENV_CACHE = env;
  return env;
}

// Escape a JS string as a Postgres string literal.
function lit(v) {
  if (v === null || v === undefined) return "NULL";
  return "'" + String(v).replace(/'/g, "''") + "'";
}
function num(v) {
  // Reject silent coercions: num("")/num(null) used to become 0 and
  // num("0x10") became 16, turning missing input into a real query value.
  if (typeof v === "boolean" || v === null || v === undefined ||
      (typeof v === "string" && !/^-?\d+(\.\d+)?$/.test(v.trim())))
    throw new Error("not a number");
  const n = Number(v);
  if (!Number.isFinite(n)) throw new Error("not a number");
  return String(n);
}

// Resolve the psql binary. Stress-test fix 2026-12-04: db.js spawned bare
// "psql", which is NOT on PATH after a fresh apt install (it lives in
// /usr/lib/postgresql/*/bin). The core's DB access broke silently on a
// recovered VM. Resolve in order: FB_PG_BIN env, apt layout, EDB vendor
// copy, bare "psql" fallback.
function resolvePsql() {
  const fs = require("fs");
  const path = require("path");
  const candidates = [];
  if (process.env.FB_PG_BIN) candidates.push(path.join(process.env.FB_PG_BIN, "psql"));
  try {
    const base = "/usr/lib/postgresql";
    if (fs.existsSync(base)) {
      for (const v of fs.readdirSync(base).sort().reverse()) {
        candidates.push(path.join(base, v, "bin", "psql"));
      }
    }
  } catch {}
  candidates.push(path.join(__dirname, "..", "..", "vendor", "postgres", "lib", "postgresql", "16", "bin", "psql"));
  candidates.push("psql");
  for (const c of candidates) {
    if (c === "psql") return c;
    try { if (fs.existsSync(c)) return c; } catch {}
  }
  return "psql";
}
const PSQL_BIN = resolvePsql();

// Connection parameters, shared by spawn + pool paths. Env contract
// matches the neon-render deploy copy: FB_PG_HOST / FB_PG_PORT /
// FB_PG_DATABASE / FB_PG_USER, SSL via PGSSLMODE (or FB_PG_SSLMODE).
// Passwords come from opts/.env/process env only and reach psql via
// the PGPASSWORD child env — never argv.
function resolveConn(opts = {}) {
  const env = loadEnv();
  const user = opts.user || env.FB_PG_USER || "francobase_app";
  const password = opts.password ||
    (user === "postgres" ? env.FB_PG_SUPER_PASSWORD : env.FB_APP_DB_PASSWORD) || "";
  return {
    user,
    password,
    db: opts.db || env.FB_PG_DATABASE || "francobase",
    host: env.FB_PG_HOST || "127.0.0.1",
    port: String(env.FB_PG_PORT || "5432"),
    sslmode: process.env.PGSSLMODE || env.PGSSLMODE || env.FB_PG_SSLMODE || "prefer",
    timeoutMs: Number(opts.timeoutMs) > 0 ? Number(opts.timeoutMs) : 30000,
  };
}
function childEnv(conn) {
  return {
    ...process.env,
    PGPASSWORD: conn.password,
    PGSSLMODE: conn.sslmode,
    PGCONNECT_TIMEOUT: "10",
    PGKEEPALIVES: "1",
    PGKEEPALIVES_IDLE: "30",
    PAGER: "off",
  };
}
function psqlArgs(conn) {
  // -X: never read ~/.psqlrc (a stray rc file must not change framing).
  // -w: never prompt for a password — fail fast instead of hanging.
  return ["-X", "-w", "-h", conn.host, "-p", conn.port, "-U", conn.user, "-d", conn.db,
    "-v", "ON_ERROR_STOP=1", "-t", "-A"];
}
function errorFromStderr(stderr, fallback) {
  const lines = String(stderr || "").split("\n")
    .filter((l) => l.trim() && !/current transaction is aborted/.test(l));
  const msg = lines.slice(-3).join(" ").trim() || fallback || "unknown error";
  return new Error("psql failed: " + msg);
}

// --- spawn-per-query path (original; fallback + FB_PG_POOL=0) ---
function psqlSpawn(sql, conn) {
  return new Promise((resolve, reject) => {
    execFile(
      PSQL_BIN,
      [...psqlArgs(conn), "-c", sql],
      { env: childEnv(conn), maxBuffer: 64 * 1024 * 1024, timeout: conn.timeoutMs },
      (err, stdout, stderr) => {
        if (err) reject(errorFromStderr(stderr, (err.message || "").trim().split("\n").slice(-3).join(" ")));
        else resolve(stdout);
      }
    );
  });
}

// --- persistent psql coprocess pool ---
const POOLS = new Map(); // key -> { conn, size, sessions:[], waiters:[] }
let poolFailureLogged = false;
function poolEnabled() {
  const v = String(process.env.FB_PG_POOL ?? "1").toLowerCase();
  return !(v === "0" || v === "false" || v === "no" || v === "off");
}
function poolKey(conn) {
  const pwHash = crypto.createHash("sha256").update(conn.password).digest("hex").slice(0, 16);
  return [conn.host, conn.port, conn.db, conn.user, conn.sslmode, pwHash].join("|");
}
function getPool(conn) {
  const key = poolKey(conn);
  let pool = POOLS.get(key);
  if (!pool) {
    const size = Math.min(32, Math.max(1, Number(process.env.FB_PG_POOL_SIZE) || 4));
    pool = { conn, size, sessions: [], waiters: [] };
    POOLS.set(key, pool);
  }
  return pool;
}
function setRef(session, on) {
  const m = on ? "ref" : "unref";
  for (const x of [session.proc, session.proc.stdin, session.proc.stdout, session.proc.stderr]) {
    try { if (x && x[m]) x[m](); } catch {}
  }
}
function destroySession(pool, session) {
  session.dead = true;
  const i = pool.sessions.indexOf(session);
  if (i >= 0) pool.sessions.splice(i, 1);
  if (session.idleTimer) { clearTimeout(session.idleTimer); session.idleTimer = null; }
  try { session.proc.stdin.end(); } catch {}
  try { session.proc.kill("SIGTERM"); } catch {}
  // A queued waiter may now be able to spawn a replacement.
  serveWaiters(pool);
}
function createSession(pool) {
  const conn = pool.conn;
  const args = psqlArgs(conn).map((a) => (a === "ON_ERROR_STOP=1" ? "ON_ERROR_STOP=0" : a));
  const proc = spawn(PSQL_BIN, args, { env: childEnv(conn), stdio: ["pipe", "pipe", "pipe"] });
  const session = {
    proc, busy: true, dead: false, buf: "", stderrBuf: "",
    current: null, lastUsed: Date.now(), uses: 0, idleTimer: null,
    ready: null,
  };
  proc.stdout.setEncoding("utf8");
  proc.stderr.setEncoding("utf8");
  proc.stdout.on("data", (chunk) => {
    session.buf += chunk;
    if (session.buf.length > 64 * 1024 * 1024) {
      const cur = session.current;
      destroySession(pool, session);
      if (cur) { session.current = null; cur.reject(new Error("psql failed: result exceeded 64MB buffer")); }
      return;
    }
    const cur = session.current;
    if (!cur) return;
    const markerLine = cur.marker + "\n";
    let idx = session.buf.indexOf("\n" + markerLine);
    let out;
    if (idx >= 0) { out = session.buf.slice(0, idx + 1); session.buf = session.buf.slice(idx + 1 + markerLine.length); }
    else if (session.buf.startsWith(markerLine)) { out = ""; session.buf = session.buf.slice(markerLine.length); }
    else return;
    session.current = null;
    clearTimeout(cur.timer);
    cur.finish(out);
  });
  proc.stderr.on("data", (chunk) => {
    session.stderrBuf = (session.stderrBuf + chunk).slice(-16384);
  });
  const onGone = (what) => {
    if (session.dead) return;
    const cur = session.current;
    session.current = null;
    destroySession(pool, session);
    if (cur) {
      clearTimeout(cur.timer);
      cur.reject(errorFromStderr(session.stderrBuf, what));
    }
  };
  proc.on("error", (e) => onGone("psql session failed to start: " + e.message));
  proc.on("exit", (code, signal) => onGone(`psql session exited (code ${code}${signal ? ", signal " + signal : ""})`));
  proc.stdin.on("error", () => {}); // EPIPE surfaces via exit handler
  pool.sessions.push(session);
  // Init handshake: proves connect + auth before the session is usable.
  session.ready = runFramed(pool, session, "", null, 15000, true)
    .then(() => session);
  return session;
}
// Send one framed unit and resolve with raw stdout up to the marker.
// payload is the full SQL text to write before the marker SELECT.
// sentinel (optional) must appear as its own output line for success.
function runFramed(pool, session, payload, sentinel, timeoutMs, isHandshake) {
  return new Promise((resolve, reject) => {
    const marker = "__FB_DONE_" + crypto.randomBytes(12).toString("hex") + "__";
    session.stderrBuf = "";
    const cur = {
      marker, reject,
      timer: setTimeout(() => {
        if (session.current === cur) session.current = null;
        destroySession(pool, session);
        reject(new Error(`psql failed: query timed out after ${timeoutMs}ms`));
      }, timeoutMs),
      finish(out) {
        if (sentinel && !out.split("\n").includes(sentinel)) {
          // Error path: stderr may lag stdout by a tick — brief grace
          // to capture the real message before rejecting. The session
          // itself is clean (COMMIT rolled back + DISCARD ALL ran);
          // if DISCARD ALL never printed, state is uncertain: destroy.
          const discardOk = out.split("\n").includes("DISCARD ALL");
          setTimeout(() => {
            if (!discardOk) destroySession(pool, session);
            reject(errorFromStderr(session.stderrBuf, "query failed"));
          }, 30);
          return;
        }
        if (!isHandshake && sentinel && !out.split("\n").includes("DISCARD ALL")) {
          destroySession(pool, session); // reset unproven — never reuse
        }
        resolve(out);
      },
    };
    if (cur.timer.unref) cur.timer.unref();
    session.current = cur;
    setRef(session, true);
    try {
      session.proc.stdin.write(payload + `\nSELECT '${marker}';\n`);
    } catch (e) {
      session.current = null;
      clearTimeout(cur.timer);
      destroySession(pool, session);
      reject(errorFromStderr(session.stderrBuf, e.message));
    }
  });
}
function serveWaiters(pool) {
  while (pool.waiters.length) {
    const idle = pool.sessions.find((s) => !s.busy && !s.dead);
    if (idle) {
      const w = pool.waiters.shift();
      clearTimeout(w.timer);
      idle.busy = true;
      w.resolve(idle);
      continue;
    }
    if (pool.sessions.filter((s) => !s.dead).length < pool.size) {
      const w = pool.waiters.shift();
      clearTimeout(w.timer);
      const session = createSession(pool);
      session.ready.then(() => w.resolve(session), (e) => { e._poolInitFailure = true; w.reject(e); });
      continue;
    }
    break;
  }
}
async function acquire(pool, deadlineMs) {
  for (let attempt = 0; attempt < 3; attempt++) {
    let session = pool.sessions.find((s) => !s.busy && !s.dead);
    if (session) {
      session.busy = true;
    } else if (pool.sessions.filter((s) => !s.dead).length < pool.size) {
      session = createSession(pool);
      try {
        await session.ready; // throws on init failure -> caller falls back
      } catch (e) {
        e._poolInitFailure = true;
        throw e;
      }
    } else {
      session = await new Promise((resolve, reject) => {
        const w = { resolve, reject, timer: null };
        w.timer = setTimeout(() => {
          const i = pool.waiters.indexOf(w);
          if (i >= 0) pool.waiters.splice(i, 1);
          reject(new Error(`psql failed: timed out after ${deadlineMs}ms waiting for a pooled connection`));
        }, deadlineMs);
        if (w.timer.unref) w.timer.unref();
        pool.waiters.push(w);
      });
    }
    if (session.idleTimer) { clearTimeout(session.idleTimer); session.idleTimer = null; }
    // Ping a session that sat idle: a remote DB may have dropped it
    // (Neon scale-to-zero). The real query has not been sent yet, so
    // respawning here cannot double-execute anything.
    if (Date.now() - session.lastUsed > 2000) {
      try {
        await runFramed(pool, session, "SELECT 1;", null, Math.min(5000, deadlineMs), true);
      } catch {
        destroySession(pool, session);
        continue;
      }
    }
    return session;
  }
  throw new Error("psql failed: could not establish a pooled connection");
}
function release(pool, session) {
  session.busy = false;
  session.lastUsed = Date.now();
  session.uses++;
  if (session.dead) { serveWaiters(pool); return; }
  if (session.uses >= 1000) { destroySession(pool, session); return; }
  if (pool.waiters.length) { serveWaiters(pool); return; }
  setRef(session, false);
  const idleMs = process.env.FB_PG_POOL_IDLE_MS === undefined
    ? 30000 : Number(process.env.FB_PG_POOL_IDLE_MS);
  if (idleMs > 0) {
    session.idleTimer = setTimeout(() => {
      if (!session.busy && !session.dead) destroySession(pool, session);
    }, idleMs);
    if (session.idleTimer.unref) session.idleTimer.unref();
  }
}
// SQL that must not run pooled/wrapped. Detection is deliberately
// over-broad (strings/comments can false-positive) — spawn is always
// correct, just slower.
function poolable(sql, internal) {
  if (internal) return true;
  const s = String(sql);
  if (/^\s*\\/m.test(s)) return false; // psql meta-command
  if (/\b(begin|commit|rollback|end\s+transaction|start\s+transaction)\b/i.test(s)) return false;
  if (/\b(vacuum|discard|listen|unlisten|checkpoint|cluster|concurrently)\b/i.test(s)) return false;
  if (/\b(create|drop)\s+database\b/i.test(s)) return false;
  if (/\bcopy\b[\s\S]*\b(stdin|stdout)\b/i.test(s)) return false;
  if (/\bprepare\s+transaction\b/i.test(s)) return false;
  if (/\balter\s+type\b[\s\S]*\badd\s+value\b/i.test(s)) return false;
  return true;
}
async function psqlPooled(sql, conn, opts) {
  const pool = getPool(conn);
  const internal = Boolean(opts && opts._sentinel);
  const session = await acquire(pool, conn.timeoutMs);
  try {
    let payload, sentinel;
    if (internal) {
      // queryAs/queryAsRollback: already BEGIN...COMMIT/ROLLBACK with
      // their own sentinel before the closing tag.
      sentinel = opts._sentinel;
      payload = sql + "\nDISCARD ALL;";
    } else {
      sentinel = "__FB_OK_" + crypto.randomBytes(12).toString("hex") + "__";
      payload = `BEGIN;\n${sql}\n;\nSELECT '${sentinel}';\nCOMMIT;\nDISCARD ALL;`;
    }
    const out = await runFramed(pool, session, payload, sentinel, conn.timeoutMs, false);
    // Strip exactly the framing we added; user output (incl. its own
    // command tags and any BEGIN/COMMIT-looking data lines) is kept.
    const lines = out.split("\n");
    if (lines[lines.length - 1] === "") lines.pop();
    // suffix: DISCARD ALL, (COMMIT if wrapped), sentinel
    if (lines[lines.length - 1] === "DISCARD ALL") lines.pop();
    if (!internal && lines[lines.length - 1] === "COMMIT") lines.pop();
    if (lines[lines.length - 1] === sentinel) lines.pop();
    if (!internal && lines[0] === "BEGIN") lines.shift();
    return lines.length ? lines.join("\n") + "\n" : "";
  } finally {
    release(pool, session);
  }
}

// Run psql as the given DB user against the DB. Returns stdout.
// opts: { user, password, db, timeoutMs } — defaults from env
// (FB_PG_USER, FB_PG_DATABASE, FB_PG_HOST, FB_PG_PORT) then local values.
async function psql(sql, opts = {}) {
  const conn = resolveConn(opts);
  if (!poolEnabled() || !poolable(sql, Boolean(opts && opts._sentinel))) {
    return psqlSpawn(sql, conn);
  }
  try {
    return await psqlPooled(sql, conn, opts);
  } catch (e) {
    // Pool init failure (connect/auth/handshake) -> spawn fallback.
    // A real SQL error from a healthy session must NOT retry (the
    // statement may have had effects before failing — though our
    // wrapper rolls back, retrying would change error semantics).
    if (e && e._poolInitFailure) {
      if (!poolFailureLogged) {
        poolFailureLogged = true;
        console.error("francobase db pool unavailable, falling back to spawn-per-query: " + e.message);
      }
      return psqlSpawn(sql, conn);
    }
    throw e;
  }
}

// Run a SELECT and return parsed rows (array). The query must be a SELECT.
async function query(sql, opts) {
  const wrapped = `SELECT COALESCE(json_agg(row_to_json(t)), '[]'::json) AS j FROM (${sql}) t`;
  const out = await psql(wrapped, opts);
  const line = out.trim().split("\n").pop() || "[]";
  return JSON.parse(line);
}

// Run a statement that returns rows (INSERT/UPDATE/DELETE ... RETURNING).
// Wrapped as a data-modifying CTE so the rows come back as JSON.
async function queryReturning(sql, opts) {
  const out = await psql(`WITH _r AS (${sql}) SELECT COALESCE(json_agg(row_to_json(_r)), '[]'::json) AS j FROM _r`, opts);
  const line = out.trim().split("\n").pop() || "[]";
  return JSON.parse(line);
}

// Run a statement with no result (DDL etc). Returns raw stdout.
async function exec(sql, opts) {
  return psql(sql, opts);
}

// --- Per-caller security context (Supabase parity, 2026-12-04) ---
// Run ONE statement as a specific role with the caller's JWT claims
// injected, inside a single transaction:
//   BEGIN; SET LOCAL ROLE <role>; set_config('request.jwt.claims', ...);
//   <sql>; COMMIT;
// On the pool this is safe because SET LOCAL + set_config(...,true)
// die at COMMIT and DISCARD ALL resets the session before reuse; on
// the spawn path the fresh process is the reset. RLS policies read
// request.jwt.claims. `sql` must be a single statement ending in
// ... RETURNING (or a SELECT); result rows are returned parsed, like
// queryReturning. Roles are allowlisted — never interpolate a
// caller-supplied role name. The sentinel SELECT before COMMIT is the
// pool's in-band success proof (absent => the unit errored).
const CALLER_ROLES = new Set(["anon", "authenticated", "service_role"]);
function ident(name) {
  if (!/^[a-z_][a-z0-9_]*$/.test(name)) throw new Error("bad identifier: " + name);
  return '"' + name + '"';
}
// Parse psql output for a wrapped multi-statement query (BEGIN ... COMMIT
// or ROLLBACK). psql prints one line per statement result INCLUDING the
// command tags BEGIN / SET / COMMIT / ROLLBACK (tuples-only mode does not
// suppress them), so the json_agg result is NOT the last line. The
// json_agg result is the line starting with '[' — take the LAST such line.
// (2026-12-04 bug found by the live storage test: queryAs always parsed
// "COMMIT" as JSON and threw, so every storage gate failed.)
function parseJsonAgg(out) {
  const lines = out.trim().split("\n").filter(Boolean);
  const line = [...lines].reverse().find((l) => l.trim().startsWith("[")) || "[]";
  return JSON.parse(line);
}
async function queryAs(role, claims, sql, opts) {
  if (!CALLER_ROLES.has(role)) throw new Error("queryAs: role not allowed: " + role);
  const claimsJson = JSON.stringify(claims || {});
  const inner = sql.trim().replace(/;+\s*$/, "");
  const sentinel = "__FB_OK_" + crypto.randomBytes(12).toString("hex") + "__";
  const wrapped =
    `BEGIN; SET LOCAL ROLE ${ident(role)}; ` +
    `SELECT set_config('request.jwt.claims', ${lit(claimsJson)}, true); ` +
    `WITH _r AS (${inner}) SELECT COALESCE(json_agg(row_to_json(_r)), '[]'::json) AS j FROM _r; ` +
    `SELECT '${sentinel}'; COMMIT;`;
  const out = await psql(wrapped, { ...(opts || {}), _sentinel: sentinel });
  return parseJsonAgg(out);
}

// --- RLS simulator (2026-12-04) ---
// Same security-context injection as queryAs, but the transaction is
// ROLLED BACK instead of committed, so a test query can be run as any
// user UUID + role without touching real data. Only a single SELECT/WITH
// statement is allowed — anything else is rejected before it reaches
// Postgres. The SELECT still returns its rows (it runs before ROLLBACK).
async function queryAsRollback(role, claims, sql, opts) {
  if (!CALLER_ROLES.has(role)) throw new Error("queryAsRollback: role not allowed: " + role);
  const inner = sql.trim().replace(/;+\s*$/, "");
  if (!/^\s*(select|with)\b/i.test(inner) || /;/.test(inner)) {
    throw new Error("queryAsRollback: only a single SELECT/WITH statement is allowed");
  }
  const claimsJson = JSON.stringify(claims || {});
  const sentinel = "__FB_OK_" + crypto.randomBytes(12).toString("hex") + "__";
  const wrapped =
    `BEGIN; SET LOCAL ROLE ${ident(role)}; ` +
    `SELECT set_config('request.jwt.claims', ${lit(claimsJson)}, true); ` +
    `WITH _r AS (${inner}) SELECT COALESCE(json_agg(row_to_json(_r)), '[]'::json) AS j FROM _r; ` +
    `SELECT '${sentinel}'; ROLLBACK;`;
  const out = await psql(wrapped, { ...(opts || {}), _sentinel: sentinel });
  return parseJsonAgg(out);
}

module.exports = { loadEnv, lit, num, psql, query, queryReturning, exec, queryAs, queryAsRollback, ident };
