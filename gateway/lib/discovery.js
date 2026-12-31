"use strict";
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const utilityLib = require("./utility");

const DISCOVERY_FILES = {
  "/agent.json": "agent.json",
  "/llms.txt": "llms.txt",
  "/.well-known/agent.json": "agent.json",
};

function corsEnvFrom(env) {
  return env || process.env;
}

function handleDiscovery(req, res, rootDir, env) {
  const url = new URL(req.url, "http://localhost");
  if (!Object.prototype.hasOwnProperty.call(DISCOVERY_FILES, url.pathname)) return false;
  if (req.method !== "GET" && req.method !== "HEAD") return false;
  const filename = DISCOVERY_FILES[url.pathname];
  const cors = utilityLib.corsHeaders(req, corsEnvFrom(env));
  let body;
  try {
    body = fs.readFileSync(path.join(rootDir, filename));
  } catch (e) {
    if (req.method === "HEAD") {
      res.writeHead(404, { "content-type": "application/json", ...cors });
      res.end();
      return true;
    }
    res.writeHead(404, { "content-type": "application/json", ...cors });
    res.end(JSON.stringify({ ok: false, error: "not found" }));
    return true;
  }
  const ct = filename.endsWith(".json") ? "application/json" : "text/plain; charset=utf-8";
  const etag = '"' + crypto.createHash("sha256").update(body).digest("hex").slice(0, 32) + '"';
  const inm = String(req.headers["if-none-match"] || "").split(",").map((s) => s.trim().replace(/^W\//, ""));
  if (inm.includes("*") || inm.includes(etag)) {
    res.writeHead(304, { etag, "cache-control": "public, max-age=300", ...cors });
    res.end();
    return true;
  }
  const headers = { "content-type": ct, "content-length": body.length, "cache-control": "public, max-age=300", etag, ...cors };
  res.writeHead(200, headers);
  if (req.method === "HEAD") {
    res.end();
    return true;
  }
  res.end(body);
  return true;
}

module.exports = { handleDiscovery, DISCOVERY_FILES };
