#!/usr/bin/env node
// FrancoBase MCP stdio adapter: bridges stdio MCP clients (Claude Desktop,
// Cursor, Glama checks) to a running FrancoBase instance's HTTP MCP endpoint.
//   FB_MCP_URL    default http://127.0.0.1:8080/ai/mcp
//   FB_MCP_TOKEN  service-role JWT or the instance's FB_MCP_TOKEN
// initialize/tools/list answer locally; tools/call forwards to the instance
// and returns a truthful config error when no token/instance is reachable.
import readline from "node:readline";

const TOOLS = [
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
const URL_ = process.env.FB_MCP_URL || "http://127.0.0.1:8080/ai/mcp";
const TOKEN = process.env.FB_MCP_TOKEN || process.env.FB_SERVICE_ROLE_KEY || "";
const send = (o) => process.stdout.write(JSON.stringify(o) + "\n");
const rpc = (id, result) => send({ jsonrpc: "2.0", id: id ?? null, result });
const rpcErr = (id, code, message) => send({ jsonrpc: "2.0", id: id ?? null, error: { code, message } });

async function forward(id, params) {
  if (!TOKEN) return rpc(id, { isError: true, content: [{ type: "text",
    text: "FB_MCP_TOKEN not set: point FB_MCP_URL at your FrancoBase /ai/mcp endpoint and set FB_MCP_TOKEN to its service-role JWT or FB_MCP_TOKEN." }] });
  try {
    const r = await fetch(URL_, { method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${TOKEN}` },
      body: JSON.stringify({ jsonrpc: "2.0", id, method: "tools/call", params }) });
    const j = await r.json();
    if (j.result) return rpc(id, j.result);
    return rpc(id, { isError: true, content: [{ type: "text",
      text: `FrancoBase MCP error ${r.status}: ${j.error?.message || "unknown"}` }] });
  } catch (e) {
    return rpc(id, { isError: true, content: [{ type: "text",
      text: `Cannot reach FrancoBase at ${URL_}: ${e.message}` }] });
  }
}

const rl = readline.createInterface({ input: process.stdin });
rl.on("line", async (line) => {
  if (!line.trim()) return;
  let m; try { m = JSON.parse(line); } catch { return rpcErr(null, -32700, "parse error"); }
  const { id, method, params } = m;
  if (method === "initialize") return rpc(id, {
    protocolVersion: params?.protocolVersion || "2025-03-26",
    capabilities: { tools: {} },
    serverInfo: { name: "francobase", version: "1.8.0" } });
  if (method?.startsWith("notifications/")) return;
  if (method === "ping") return rpc(id, {});
  if (method === "tools/list") return rpc(id, { tools: TOOLS });
  if (method === "tools/call") return forward(id, params);
  return rpcErr(id, -32601, "method not found");
});
