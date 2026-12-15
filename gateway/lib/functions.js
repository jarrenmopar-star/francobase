// FrancoBase Edge Functions (2026-12-15) — Supabase-style.
//   POST   /functions/v1/:name   invoke (JWT verified unless verify_jwt=false)
//   PUT    /admin/functions/:name deploy {code, verify_jwt} (service_role)
//   GET    /admin/functions       list (service_role)
//   DELETE /admin/functions/:name (service_role)
// Function contract (Deno): export default async (req) => new Response(...)
// Runs in a Deno subprocess: --allow-net only (no fs/env/run), 10s timeout,
// 1MB code cap, response capped 1MB. Own-code execution for self-hosters;
// not a multi-tenant hostile-code sandbox.
"use strict";
const crypto = require("crypto");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { spawn } = require("child_process");

const NAME_RE = /^[a-z0-9][a-z0-9-]{0,62}$/;
const RUNNER = `
const fn = (await import(Deno.args[0])).default;
const input = JSON.parse(await new Response(Deno.stdin.readable).text());
const req = new Request(input.url, { method: input.method,
  headers: input.headers, body: ["GET","HEAD"].includes(input.method) ? undefined : input.body });
try {
  const res = await fn(req);
  const text = await res.text();
  console.log(JSON.stringify({ status: res.status,
    headers: Object.fromEntries(res.headers.entries()), body: text.slice(0, 1048576) }));
} catch (e) {
  console.log(JSON.stringify({ status: 500, headers: {"content-type":"application/json"},
    body: JSON.stringify({ error: String(e && e.message || e).slice(0, 500) }) }));
}`;
let runnerPath = null;
function ensureRunner() {
  if (!runnerPath) {
    runnerPath = path.join(os.tmpdir(), "fb-fn-runner.ts");
    fs.writeFileSync(runnerPath, RUNNER);
  }
  return runnerPath;
}
function denoBin(env) {
  if (env.FB_DENO_BIN) return env.FB_DENO_BIN;
  const vendored = path.join(__dirname, "..", "..", "vendor", "deno", "bin", "deno");
  return fs.existsSync(vendored) ? vendored : "deno";
}
async function runFunction(env, code, input) {
  const hash = crypto.createHash("sha256").update(code).digest("hex").slice(0, 24);
  const file = path.join(os.tmpdir(), "fb-fn-" + hash + ".ts");
  if (!fs.existsSync(file)) fs.writeFileSync(file, code);
  return new Promise((resolve) => {
    const child = spawn(denoBin(env),
      ["run", "--quiet", "--allow-net", "--allow-read=" + file, ensureRunner(), file],
      { env: { PATH: process.env.PATH, HOME: os.tmpdir(), DENO_DIR: path.join(os.tmpdir(), "fb-deno") } });
    let out = "", err = "";
    const timer = setTimeout(() => { child.kill("SIGKILL"); }, 10000);
    child.stdout.on("data", (d) => { out += d; if (out.length > 2 * 1048576) child.kill("SIGKILL"); });
    child.stderr.on("data", (d) => { err += d; });
    child.on("error", (e) => { clearTimeout(timer); resolve({ status: 500, error: "deno unavailable: " + e.message }); });
    child.on("close", () => {
      clearTimeout(timer);
      try { resolve(JSON.parse(out.trim().split("\n").pop())); }
      catch { resolve({ status: 500, error: ("function failed: " + err).slice(0, 500) }); }
    });
    child.stdin.end(JSON.stringify(input));
  });
}

async function handle(req, res, parts, url, helpers) {
  const { send, readJson, readBody, requireAuth, db } = helpers;
  const env = { ...(helpers.env || {}), ...process.env };
  const fail = (s, e) => { send(res, s, { ok: false, error: e }); return true; };
  const auth = (roles) => {
    try { return requireAuth(req, roles); }
    catch (e) { send(res, e.status || 401, { ok: false, error: e.message }); return null; }
  };
  try {
    // ---- admin deploy/list/delete ----
    if (parts[0] === "admin" && parts[1] === "functions") {
      if (!auth(["service_role"])) return true;
      if (req.method === "GET" && parts.length === 2) {
        const rows = await db.query(
          "SELECT name, version, verify_jwt, created_at, updated_at FROM functions.definitions ORDER BY name");
        send(res, 200, { ok: true, functions: rows });
        return true;
      }
      const name = parts[2] || "";
      if (!NAME_RE.test(name)) return fail(400, "invalid function name");
      if (req.method === "PUT" && parts.length === 3) {
        const body = await readJson(req).catch(() => null);
        if (!body || typeof body.code !== "string" || !body.code.trim())
          return fail(400, "code (string) required");
        if (body.code.length > 1048576) return fail(413, "code too large (1MB max)");
        const rows = await db.queryReturning(
          `INSERT INTO functions.definitions (name, code, verify_jwt) VALUES ` +
          `(${db.lit(name)}, ${db.lit(body.code)}, ${body.verify_jwt === false ? "false" : "true"}) ` +
          `ON CONFLICT (name) DO UPDATE SET code = EXCLUDED.code, ` +
          `verify_jwt = EXCLUDED.verify_jwt, version = functions.definitions.version + 1, updated_at = now() ` +
          `RETURNING name, version, verify_jwt, updated_at`);
        send(res, 200, { ok: true, function: rows[0] });
        return true;
      }
      if (req.method === "DELETE" && parts.length === 3) {
        await db.queryReturning(
          `DELETE FROM functions.definitions WHERE name = ${db.lit(name)} RETURNING name`);
        send(res, 200, { ok: true, deleted: name });
        return true;
      }
      return fail(405, "method not allowed");
    }
    // ---- invoke ----
    if (parts[0] === "functions" && parts[1] === "v1" && parts.length === 3) {
      const name = parts[2];
      if (!NAME_RE.test(name)) return fail(404, "function not found");
      const rows = await db.query(
        `SELECT code, verify_jwt FROM functions.definitions WHERE name = ${db.lit(name)}`);
      if (!rows[0]) return fail(404, "function not found");
      if (rows[0].verify_jwt && !auth(["anon", "authenticated", "service_role"])) return true;
      const raw = ["GET", "HEAD"].includes(req.method) ? "" :
        (await readBody(req)).toString("utf8").slice(0, 1048576);
      const headers = {};
      for (const [k, v] of Object.entries(req.headers)) {
        if (!["host", "content-length", "connection"].includes(k)) headers[k] = v;
      }
      const result = await runFunction(env, rows[0].code, {
        url: "http://localhost" + url.pathname + url.search,
        method: req.method, headers, body: raw,
      });
      if (result.error && !result.body) return fail(result.status || 500, result.error);
      res.writeHead(result.status || 200, result.headers || {});
      res.end(result.body || "");
      return true;
    }
    return false;
  } catch (e) {
    return fail(500, String(e.message || e).slice(0, 300));
  }
}

module.exports = { handle };
