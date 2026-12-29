// FrancoBase AI-native layer (2026-12-15).
//   POST /ai/chat        RAG chat over vectors.docs, BYOK (x-ai-api-key
//                        header or FB_AI_API_KEY), OpenAI-compatible base
//                        (x-ai-base-url / FB_AI_BASE_URL, https only).
//   POST /ai/auto-embed  service_role: attach auto-embedding trigger to a
//                        public table text column (migration 020).
//   POST /ai/mcp         Model Context Protocol (JSON-RPC 2.0, stateless):
//                        initialize, tools/list, tools/call
//                        (health, vector_search, list_tables, table_rows).
//                        Auth: service_role JWT or FB_MCP_TOKEN bearer.
"use strict";

const IDENT_RE = /^[a-zA-Z_][a-zA-Z0-9_]{0,62}$/;

function isPlainObject(v) { return v && typeof v === "object" && !Array.isArray(v); }

function safeBaseUrl(raw, allowLocal) {
  let u;
  try { u = new URL(raw); } catch { return null; }
  // FB_AI_ALLOW_LOCAL=1: self-hosters running Ollama/LM Studio locally.
  if (allowLocal && /^https?:$/.test(u.protocol))
    return u.toString().replace(/\/+$/, "");
  if (u.protocol !== "https:") return null;
  if (u.username || u.password) return null; // credentials in URL leak into logs
  const host = u.hostname.toLowerCase();
  if (host === "localhost" || host.endsWith(".local") || host.endsWith(".internal")) return null;
  if (/^\d+\.\d+\.\d+\.\d+$/.test(host)) {
    const [a, b] = host.split(".").map(Number);
    if (a === 10 || a === 127 || a === 0 || (a === 172 && b >= 16 && b <= 31) ||
        (a === 192 && b === 168) || (a === 169 && b === 254) ||
        (a === 100 && b >= 64 && b <= 127) || // CGNAT shared address space
        (a === 192 && b === 0) || (a === 198 && (b === 18 || b === 19)) ||
        (a === 198 && b === 51) || (a === 203 && b === 0) || a >= 240) return null;
  }
  if (host.includes(":")) return null; // IPv6 literal
  return u.toString().replace(/\/+$/, "");
}

async function embedQuery(env, text) {
  if (!env.FB_EMBEDDING_URL) return null;
  const res = await fetch(env.FB_EMBEDDING_URL, {
    method: "POST",
    headers: { "Content-Type": "application/json",
      ...(env.FB_EMBEDDING_KEY ? { Authorization: "Bearer " + env.FB_EMBEDDING_KEY } : {}) },
    body: JSON.stringify({ model: env.FB_EMBEDDING_MODEL || "gemini-embedding-2",
      input: text, task_type: "RETRIEVAL_QUERY" }),
  });
  const data = await res.json().catch(() => ({}));
  const vec = data && data.data && data.data[0] && data.data[0].embedding;
  return Array.isArray(vec) ? vec : null;
}

async function vectorSearch(db, env, query, matchCount, filter) {
  const vec = await embedQuery(env, query);
  if (!vec) return null;
  const literal = "[" + vec.map((n) => Number(n).toFixed(8)).join(",") + "]";
  return db.query(
    `SELECT id, source_table, record_id, content, metadata, similarity ` +
    `FROM vectors.search(${db.lit(literal)}::vector, ${db.num(matchCount)}, ` +
    `${db.lit(JSON.stringify(filter || {}))}::jsonb)`);
}

async function handleChat(c, req, res, body) {
  const message = String(body.message || "").trim();
  if (!message || message.length > 8000) return c.fail(400, "message (1-8000 chars) required");
  const apiKey = req.headers["x-ai-api-key"] || c.env.FB_AI_API_KEY;
  if (!apiKey) return c.fail(400, "BYOK: pass x-ai-api-key header or set FB_AI_API_KEY");
  const base = safeBaseUrl(req.headers["x-ai-base-url"] || c.env.FB_AI_BASE_URL || "https://api.openai.com/v1", c.env.FB_AI_ALLOW_LOCAL === "1");
  if (!base) return c.fail(400, "invalid AI base URL (https public host required)");
  const model = String(body.model || c.env.FB_AI_MODEL || "gpt-4o-mini").slice(0, 100);
  const matchCount = Math.min(Math.max(parseInt(body.match_count, 10) || 5, 1), 20);
  let sources = [];
  try { sources = (await vectorSearch(c.db, c.env, message, matchCount, body.filter)) || []; }
  catch { sources = []; }
  const context = sources.map((s, i) =>
    `[${i + 1}] (${s.source_table}/${s.record_id}, similarity ${Number(s.similarity).toFixed(3)})\n${String(s.content).slice(0, 2000)}`
  ).join("\n\n");
  const system = String(body.system || "You are a helpful assistant. Answer using the provided context when relevant; cite sources like [1]. If context is empty, answer from general knowledge and say so.").slice(0, 2000);
  let completion;
  try {
    const res2 = await fetch(base + "/chat/completions", {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: "Bearer " + apiKey },
      body: JSON.stringify({ model, messages: [
        { role: "system", content: system + (context ? "\n\nContext:\n" + context : "") },
        { role: "user", content: message },
      ] }),
    });
    completion = await res2.json().catch(() => ({}));
    if (!res2.ok) return c.fail(502, "AI provider error: " + String(completion.error?.message || res2.status).slice(0, 200));
  } catch { return c.fail(502, "AI provider unreachable"); }
  const answer = completion.choices?.[0]?.message?.content || "";
  c.send(res, 200, { ok: true, answer, model,
    sources: sources.map((s) => ({ source_table: s.source_table, record_id: s.record_id,
      similarity: s.similarity, content: String(s.content).slice(0, 500) })) });
  return true;
}

async function handleAutoEmbed(c, req, res, body) {
  const table = String(body.table || ""), column = String(body.column || "");
  const idColumn = String(body.id_column || "id");
  if (!IDENT_RE.test(table) || !IDENT_RE.test(column) || !IDENT_RE.test(idColumn))
    return c.fail(400, "table, column, id_column must be plain identifiers");
  const cols = await c.db.query(
    `SELECT column_name FROM information_schema.columns WHERE table_schema='public' ` +
    `AND table_name=${c.db.lit(table)} AND column_name IN (${c.db.lit(column)}, ${c.db.lit(idColumn)})`);
  if (cols.length < 2) return c.fail(404, "table/column not found in public schema");
  const trigger = "fb_auto_embed_" + table;
  await c.db.queryReturning(
    `DROP TRIGGER IF EXISTS ${trigger} ON public.${table} RETURNING 1`).catch(() => []);
  await c.db.queryReturning(
    `CREATE TRIGGER ${trigger} AFTER INSERT OR UPDATE OF ${column} ON public.${table} ` +
    `FOR EACH ROW EXECUTE FUNCTION ai.auto_embed(${c.db.lit(column)}, ${c.db.lit(idColumn)}) RETURNING 1`);
  c.send(res, 200, { ok: true, trigger, table, column,
    note: "new/updated rows queue into vectors.pending and embed automatically" });
  return true;
}

const MCP_TOOLS = [
  { name: "health", description: "FrancoBase health and module status",
    inputSchema: { type: "object", properties: {} } },
  { name: "vector_search", description: "Semantic search over embedded documents",
    inputSchema: { type: "object", properties: {
      query: { type: "string" }, match_count: { type: "integer" } }, required: ["query"] } },
  { name: "list_tables", description: "List public tables with approximate row counts",
    inputSchema: { type: "object", properties: {} } },
  { name: "table_rows", description: "Read rows from a public table (max 100)",
    inputSchema: { type: "object", properties: {
      table: { type: "string" }, limit: { type: "integer" } }, required: ["table"] } },
];

async function mcpCall(c, name, args) {
  if (name === "health") {
    const rows = await c.db.query("SELECT now() AS time");
    return { ok: true, service: "francobase", time: rows[0].time };
  }
  if (name === "vector_search") {
    const rows = await vectorSearch(c.db, c.env, String(args.query || ""),
      Math.min(Math.max(parseInt(args.match_count, 10) || 5, 1), 20), {});
    if (!rows) throw new Error("no embedding provider configured");
    return { results: rows };
  }
  if (name === "list_tables") {
    return { tables: await c.db.query(
      `SELECT relname AS table, n_live_tup AS approx_rows FROM pg_stat_user_tables ` +
      `WHERE schemaname='public' ORDER BY relname`) };
  }
  if (name === "table_rows") {
    const table = String(args.table || "");
    if (!IDENT_RE.test(table)) throw new Error("invalid table name");
    const limit = Math.min(Math.max(parseInt(args.limit, 10) || 20, 1), 100);
    return { rows: await c.db.query(`SELECT * FROM public.${table} LIMIT ${limit}`) };
  }
  throw new Error("unknown tool: " + name);
}

async function handleMcp(c, req, res, body) {
  const rpc = (id, result) => c.send(res, 200, { jsonrpc: "2.0", id: id ?? null, result });
  const rpcErr = (id, code, message) =>
    c.send(res, 200, { jsonrpc: "2.0", id: id ?? null, error: { code, message } });
  if (!isPlainObject(body) || body.jsonrpc !== "2.0") return rpcErr(null, -32600, "invalid request"), true;
  const { id, method, params } = body;
  if (method === "initialize") {
    return rpc(id, { protocolVersion: "2025-03-26",
      capabilities: { tools: {} },
      serverInfo: { name: "francobase", version: "1.7.0" } }), true;
  }
  if (method === "notifications/initialized") { res.writeHead(202); res.end(); return true; }
  if (method === "tools/list") return rpc(id, { tools: MCP_TOOLS }), true;
  if (method === "tools/call") {
    try {
      const out = await mcpCall(c, params?.name, params?.arguments || {});
      return rpc(id, { content: [{ type: "text", text: JSON.stringify(out) }] }), true;
    } catch (e) {
      return rpc(id, { isError: true,
        content: [{ type: "text", text: String(e.message || e).slice(0, 300) }] }), true;
    }
  }
  return rpcErr(id, -32601, "method not found"), true;
}

async function handle(req, res, parts, url, helpers) {
  if (!parts || parts[0] !== "ai") return false;
  const { send, readJson, requireAuth, db } = helpers;
  const env = { ...(helpers.env || {}) };
  for (const k of ["FB_EMBEDDING_URL", "FB_EMBEDDING_KEY", "FB_EMBEDDING_MODEL",
                   "FB_AI_API_KEY", "FB_AI_BASE_URL", "FB_AI_MODEL", "FB_MCP_TOKEN", "FB_AI_ALLOW_LOCAL"]) {
    if (env[k] === undefined && process.env[k] !== undefined) env[k] = process.env[k];
  }
  const c = { send, db, env, fail: (s, e) => { send(res, s, { ok: false, error: e }); return true; } };
  const auth = (roles) => {
    try { return requireAuth(req, roles); }
    catch (e) { send(res, e.status || 401, { ok: false, error: e.message }); return null; }
  };
  if (req.method !== "POST") return c.fail(405, "method not allowed");
  let body;
  try { body = await readJson(req); if (!isPlainObject(body)) throw new Error("json object required"); }
  catch (e) { return c.fail(400, e.message || "bad json"); }
  try {
    if (parts[1] === "chat" && parts.length === 2) {
      if (!auth(["authenticated", "service_role"])) return true;
      return await handleChat(c, req, res, body);
    }
    if (parts[1] === "auto-embed" && parts.length === 2) {
      if (!auth(["service_role"])) return true;
      return await handleAutoEmbed(c, req, res, body);
    }
    if (parts[1] === "mcp" && parts.length === 2) {
      const bearer = (req.headers.authorization || "").replace(/^Bearer\s+/i, "");
      if (!(env.FB_MCP_TOKEN && bearer === env.FB_MCP_TOKEN)) {
        if (!auth(["service_role"])) return true;
      }
      return await handleMcp(c, req, res, body);
    }
    return c.fail(404, "unknown ai route");
  } catch (e) {
    return c.fail(500, String(e.message || e).slice(0, 300));
  }
}

module.exports = { handle, safeBaseUrl };
