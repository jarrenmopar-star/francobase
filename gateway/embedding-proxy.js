// FrancoBase embedding proxy (Render container) — OpenAI-compatible
// /v1/embeddings backed by Gemini Embedding 2 (free tier), plus a
// vectors.pending embedder loop so hosted upserts actually embed.
//
// Node stdlib only. Env: GEMINI_API_KEY (required; start.sh only launches
// this when set), FB_PG_HOST/PORT/DATABASE/USER, FB_APP_DB_PASSWORD,
// FB_PG_BIN. Same contract/model/dims as the VM's bin/embedding-proxy.py
// so local and hosted vectors live in the same embedding space.
"use strict";
const http = require("http");
const https = require("https");
const { spawn } = require("child_process");

const PORT = Number(process.env.FB_EMBEDDING_PROXY_PORT || 8317);
const API_KEY = process.env.GEMINI_API_KEY || "";
const MODELS = ["gemini-embedding-2", "gemini-embedding-2-preview"];
const DEFAULT_DIMS = 1536;
const MAX_INPUTS = 64;
const MAX_CHARS = 30000;
let workingModel = null;

if (!API_KEY) {
  console.log("[embeddings] GEMINI_API_KEY unset — proxy disabled");
  process.exit(0);
}

function geminiEmbed(text, taskType, dims) {
  return new Promise((resolve, reject) => {
    const models = workingModel ? [workingModel] : MODELS;
    const tryModel = (i) => {
      if (i >= models.length) return reject(new Error("embedding failed on all model IDs"));
      const model = models[i];
      const body = JSON.stringify({
        content: { parts: [{ text }] },
        taskType,
        outputDimensionality: dims,
      });
      const req = https.request({
        hostname: "generativelanguage.googleapis.com",
        path: `/v1beta/models/${model}:embedContent`,
        method: "POST",
        headers: {
          "content-type": "application/json",
          "content-length": Buffer.byteLength(body),
          "x-goog-api-key": API_KEY,
        },
        timeout: 60000,
      }, (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          const raw = Buffer.concat(chunks).toString("utf8");
          if (res.statusCode === 404 && !workingModel) return tryModel(i + 1);
          if (res.statusCode < 200 || res.statusCode >= 300) {
            return reject(Object.assign(
              new Error(`gemini HTTP ${res.statusCode}: ${raw.slice(0, 200)}`),
              { status: res.statusCode }));
          }
          try {
            const values = JSON.parse(raw).embedding.values;
            if (!Array.isArray(values) || values.length !== dims) {
              return reject(new Error(`expected ${dims} dims, got ${values && values.length}`));
            }
            workingModel = model;
            const norm = Math.sqrt(values.reduce((s, v) => s + v * v, 0)) || 1;
            resolve({ model, vec: values.map((v) => v / norm) });
          } catch (e) { reject(e); }
        });
      });
      req.on("timeout", () => { req.destroy(); reject(new Error("gemini timeout")); });
      req.on("error", reject);
      req.end(body);
    };
    tryModel(0);
  });
}

// ---------- vectors.pending embedder (mirrors bin/vector-worker.js) ----------
const PSQL = (process.env.FB_PG_BIN || "/usr/lib/postgresql/16/bin") + "/psql";
const CONN = `host=${process.env.FB_PG_HOST || "127.0.0.1"} ` +
  `port=${process.env.FB_PG_PORT || "5432"} ` +
  `user=${process.env.FB_PG_USER || "francobase_app"} ` +
  `dbname=${process.env.FB_PG_DATABASE || "neondb"} sslmode=${process.env.PGSSLMODE || "require"}`;
const lit = (v) => v === null || v === undefined ? "NULL"
  : "'" + String(v).replace(/'/g, "''") + "'";

function psql(sql) {
  return new Promise((resolve, reject) => {
    const child = spawn(PSQL, [CONN, "-t", "-A", "-v", "ON_ERROR_STOP=1", "-c", sql], {
      env: { ...process.env, PGPASSWORD: process.env.FB_APP_DB_PASSWORD || "" },
    });
    let out = "", err = "";
    child.stdout.on("data", (c) => { out += c; });
    child.stderr.on("data", (c) => { err += c; });
    child.on("error", reject);
    child.on("close", (code) => code === 0 ? resolve(out.trim())
      : reject(new Error("psql failed: " + err.trim().slice(0, 300))));
  });
}

const BACKOFF_MIN = [1, 5, 15, 60];
async function processPending() {
  let rows;
  try {
    const out = await psql(
      "SELECT COALESCE(json_agg(row_to_json(t)), '[]'::json) FROM (" +
      "SELECT id, source_table, record_id, content, attempts FROM vectors.pending " +
      "WHERE status IN ('pending','failed') AND created_at <= now() " +
      "ORDER BY created_at LIMIT 10) t");
    rows = JSON.parse(out || "[]");
  } catch (e) {
    console.error("[embeddings] pending scan failed: " + e.message);
    return;
  }
  for (const r of rows) {
    try {
      const { vec } = await geminiEmbed(r.content || "", "RETRIEVAL_DOCUMENT", DEFAULT_DIMS);
      const literal = "[" + vec.join(",") + "]";
      await psql(
        "INSERT INTO vectors.docs (source_table, record_id, content, embedding, updated_at) " +
        `VALUES (${lit(r.source_table)}, ${lit(r.record_id)}, ${lit(r.content || "")}, ${lit(literal)}::vector, now()) ` +
        "ON CONFLICT (source_table, record_id) DO UPDATE SET content = EXCLUDED.content, " +
        "embedding = EXCLUDED.embedding, updated_at = now()");
      await psql(`DELETE FROM vectors.pending WHERE id = ${Number(r.id)}`);
      console.log(`[embeddings] embedded ${r.source_table}/${r.record_id}`);
    } catch (e) {
      const attempts = Number(r.attempts) + 1;
      try {
        if (attempts >= 5) {
          await psql(`UPDATE vectors.pending SET status='dead', attempts=${attempts}, ` +
            `last_error=${lit(e.message.slice(0, 500))} WHERE id=${Number(r.id)}`);
        } else {
          const backoff = BACKOFF_MIN[Math.min(attempts - 1, BACKOFF_MIN.length - 1)];
          await psql(`UPDATE vectors.pending SET status='failed', attempts=${attempts}, ` +
            `last_error=${lit(e.message.slice(0, 500))}, ` +
            `created_at = now() + INTERVAL '${backoff} minutes' WHERE id=${Number(r.id)}`);
        }
      } catch {}
      console.error(`[embeddings] ${r.source_table}/${r.record_id} attempt ${attempts} failed: ${e.message.slice(0, 160)}`);
    }
  }
}

// ---------- HTTP ----------
function send(res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, { "content-type": "application/json",
    "content-length": Buffer.byteLength(body) });
  res.end(body);
}

const server = http.createServer(async (req, res) => {
  try {
    if (req.method === "GET" && req.url === "/health") {
      return send(res, 200, { ok: true, service: "francobase-embeddings",
        model: workingModel || MODELS[0], dims: DEFAULT_DIMS });
    }
    if (req.method !== "POST" || req.url.replace(/\/$/, "") !== "/v1/embeddings") {
      return send(res, 404, { error: { message: "not found" } });
    }
    const chunks = [];
    let size = 0;
    for await (const c of req) {
      size += c.length;
      if (size > 2 * 1024 * 1024) return send(res, 400, { error: { message: "bad body size" } });
      chunks.push(c);
    }
    let payload;
    try { payload = JSON.parse(Buffer.concat(chunks).toString("utf8")); }
    catch { return send(res, 400, { error: { message: "bad json" } }); }
    const inputs = typeof payload.input === "string" ? [payload.input] : payload.input;
    if (!Array.isArray(inputs) || !inputs.length || inputs.length > MAX_INPUTS ||
        inputs.some((t) => typeof t !== "string" || !t.trim() || t.length > MAX_CHARS)) {
      return send(res, 400, { error: { message: "input must be a non-empty string or list of strings" } });
    }
    const taskType = payload.task_type || "SEMANTIC_SIMILARITY";
    const dims = payload.dimensions || DEFAULT_DIMS;
    const data = [];
    let model = null;
    for (let i = 0; i < inputs.length; i++) {
      const r = await geminiEmbed(inputs[i], taskType, dims);
      model = r.model;
      data.push({ object: "embedding", index: i, embedding: r.vec });
    }
    return send(res, 200, { object: "list", data, model,
      usage: { prompt_tokens: 0, total_tokens: 0 } });
  } catch (e) {
    console.error("[embeddings] request failed: " + e.message);
    return send(res, e.status === 429 ? 429 : 502,
      { error: { message: String(e.message).slice(0, 300) } });
  }
});

server.listen(PORT, "127.0.0.1", () => {
  console.log(`[embeddings] listening on 127.0.0.1:${PORT}`);
  processPending();
  setInterval(processPending, 30000);
});
