// Storage CORS regression guard (2026-12-29).
// FB_CORS_ORIGINS restricted the JSON surfaces since v1.7.0, but direct
// storage downloads hardcoded ACAO "*" (the documented known gap) and
// render/TUS/S3 sent no CORS headers at all — so an allowlist did not
// actually restrict cross-origin reads, and browser TUS uploads could
// not read Location/Upload-Offset from a frontend origin.
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { corsHeaders } = require("./utility");
const storage = require("./storage");
const storagePlus = require("./storage-plus");

const ALLOW = { FB_CORS_ORIGINS: "https://app.example.com" };

function mockRes(origin) {
  const res = {
    req: { headers: origin ? { origin } : {} },
    status: null, headers: null, body: null,
    writeHead(status, headers) { res.status = status; res.headers = headers; },
    end(body) { res.body = body; },
  };
  return res;
}

async function download(origin, env) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "fb-cors-"));
  fs.mkdirSync(path.join(root, "public"));
  fs.writeFileSync(path.join(root, "public", "hello.txt"), "hello");
  const c = {
    root, env,
    db: { lit: (v) => `'${v}'`, queryAs: async () => [{ mime: "text/plain" }] },
  };
  const res = mockRes(origin);
  await storage._internals.serveObject(
    c, res, { id: "public", public: true }, "hello.txt", "anon", {});
  fs.rmSync(root, { recursive: true, force: true });
  return res;
}

test("download reflects only allowlisted origins", async () => {
  const ok = await download("https://app.example.com", ALLOW);
  assert.strictEqual(ok.status, 200);
  assert.strictEqual(ok.headers["access-control-allow-origin"], "https://app.example.com");
  assert.strictEqual(ok.headers.vary, "Origin");

  const evil = await download("https://evil.test", ALLOW);
  assert.strictEqual(evil.status, 200); // CORS gates browsers, not curl
  assert.strictEqual(evil.headers["access-control-allow-origin"], undefined);
  assert.strictEqual(evil.headers.vary, "Origin");

  const lookalike = await download("https://app.example.com.evil.test", ALLOW);
  assert.strictEqual(lookalike.headers["access-control-allow-origin"], undefined);

  const none = await download(null, ALLOW);
  assert.strictEqual(none.headers["access-control-allow-origin"], undefined);
  assert.strictEqual(none.headers.vary, "Origin");
});

test("download stays permissive when no allowlist is configured", async () => {
  const res = await download("https://anything.test", {});
  assert.strictEqual(res.headers["access-control-allow-origin"], "*");
});

test("allowlist entries tolerate a trailing slash, origins must match exactly", () => {
  const h = corsHeaders(
    { headers: { origin: "https://app.example.com" } },
    { FB_CORS_ORIGINS: "https://app.example.com/, https://x.test" });
  assert.strictEqual(h["access-control-allow-origin"], "https://app.example.com");
  const multi = corsHeaders(
    { headers: { origin: "https://app.example.com https://evil.test" } }, ALLOW);
  assert.strictEqual(multi["access-control-allow-origin"], undefined);
});

test("corsHeaders exposes TUS/S3 response headers and caps preflight cache", () => {
  const h = corsHeaders({ headers: { origin: "https://app.example.com" } }, ALLOW);
  for (const name of ["Location", "Upload-Offset", "Upload-Length", "ETag"])
    assert.ok(h["access-control-expose-headers"].includes(name), name);
  assert.strictEqual(h["access-control-max-age"], "600");
});

test("S3 error surface obeys the allowlist", async () => {
  const helpers = {
    send: (res, s, o) => { res.writeHead(s, {}); res.end(JSON.stringify(o)); },
    readBody: async () => Buffer.alloc(0),
    requireAuth: () => { throw Object.assign(new Error("no"), { status: 401 }); },
    db: {}, env: { ...ALLOW },
  };
  for (const [origin, expected] of [
    ["https://app.example.com", "https://app.example.com"],
    ["https://evil.test", undefined],
  ]) {
    const req = { method: "GET", headers: { origin } };
    const res = mockRes(origin); res.req = req;
    await storagePlus.handle(req, res, ["storage", "v1", "s3"],
      new URL("http://x/storage/v1/s3"), helpers);
    assert.strictEqual(res.status, 403);
    assert.strictEqual(res.headers["access-control-allow-origin"], expected);
  }
});

test("TUS create returns CORS + exposed Location for allowlisted origin only", async () => {
  const helpers = {
    send: (res, s, o) => { res.writeHead(s, {}); res.end(JSON.stringify(o)); },
    readBody: async () => Buffer.alloc(0),
    requireAuth: () => ({ role: "authenticated", sub: "u1" }),
    db: {}, env: { ...ALLOW },
  };
  const meta = "bucketName " + Buffer.from("public").toString("base64") +
    ",objectName " + Buffer.from("a.txt").toString("base64");
  for (const [origin, expected] of [
    ["https://app.example.com", "https://app.example.com"],
    ["https://evil.test", undefined],
  ]) {
    const req = { method: "POST", headers: {
      origin, "upload-length": "5", "upload-metadata": meta } };
    const res = mockRes(origin); res.req = req;
    await storagePlus.handle(req, res,
      ["storage", "v1", "upload", "resumable"],
      new URL("http://x/storage/v1/upload/resumable"), helpers);
    assert.strictEqual(res.status, 201);
    assert.strictEqual(res.headers["access-control-allow-origin"], expected);
    assert.ok(res.headers.Location.startsWith("/storage/v1/upload/resumable/"));
    const id = res.headers.Location.split("/").pop();
    for (const ext of [".json", ".part"])
      fs.rmSync(path.join(os.tmpdir(), "fb-tus", id + ext), { force: true });
  }
});

test("no storage surface hardcodes a permissive ACAO again", () => {
  for (const f of ["storage.js", "storage-plus.js"]) {
    const src = fs.readFileSync(path.join(__dirname, f), "utf8");
    assert.ok(!/"access-control-allow-origin":\s*"\*"/.test(src), f);
    assert.ok(src.includes("corsHeaders"), f);
  }
});
