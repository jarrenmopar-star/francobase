"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");
const { handleDiscovery } = require("./discovery");

const root = path.join(__dirname, "../..");

function startServer() {
  const server = http.createServer((req, res) => {
    const handled = handleDiscovery(req, res, root, process.env);
    if (!handled) {
      res.statusCode = 404;
      res.end("fallthrough");
    }
  });
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => resolve({ server, port: server.address().port }));
  });
}

function req(port, method, p, headers) {
  return new Promise((resolve, reject) => {
    const r = http.request({ host: "127.0.0.1", port, path: p, method, headers }, (res) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks) }));
    });
    r.on("error", reject);
    r.end();
  });
}

test("GET /llms.txt 200 text/plain body equals file", async () => {
  const { server, port } = await startServer();
  const r = await req(port, "GET", "/llms.txt");
  const file = fs.readFileSync(path.join(root, "llms.txt"));
  assert.equal(r.status, 200);
  assert.match(r.headers["content-type"], /^text\/plain/);
  assert.deepEqual(r.body, file);
  server.close();
});

test("GET /agent.json 200 application/json parses", async () => {
  const { server, port } = await startServer();
  const r = await req(port, "GET", "/agent.json");
  assert.equal(r.status, 200);
  assert.match(r.headers["content-type"], /^application\/json/);
  JSON.parse(r.body.toString());
  server.close();
});

test("GET /.well-known/agent.json 200", async () => {
  const { server, port } = await startServer();
  const r = await req(port, "GET", "/.well-known/agent.json");
  assert.equal(r.status, 200);
  server.close();
});

test("HEAD /llms.txt 200 empty body with content-length", async () => {
  const { server, port } = await startServer();
  const r = await req(port, "HEAD", "/llms.txt");
  assert.equal(r.status, 200);
  assert.equal(r.body.length, 0);
  assert.ok(r.headers["content-length"]);
  server.close();
});

test("if-none-match with returned etag -> 304", async () => {
  const { server, port } = await startServer();
  const first = await req(port, "GET", "/llms.txt");
  const etag = first.headers.etag;
  const r = await req(port, "GET", "/llms.txt", { "if-none-match": etag });
  assert.equal(r.status, 304);
  server.close();
});

test("unknown path not handled (handler returns false)", () => {
  const res = { writeHead() {}, end() {} };
  const reqObj = { method: "GET", url: "/nope", headers: {} };
  const handled = handleDiscovery(reqObj, res, root, process.env);
  assert.equal(handled, false);
});

test("no Authorization header needed", async () => {
  const { server, port } = await startServer();
  const r = await req(port, "GET", "/llms.txt");
  assert.equal(r.status, 200);
  server.close();
});

test("etag is 32 hex quoted", async () => {
  const { server, port } = await startServer();
  const r = await req(port, "GET", "/llms.txt");
  assert.match(r.headers.etag, /^"[0-9a-f]{32}"$/);
  server.close();
});
