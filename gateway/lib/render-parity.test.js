// Render-tree parity guard: the hosted deploy tree must not drift
// silently from the release it claims to be. Added 2026-12-30 after
// the hosted instance sat at 1.7.0 (no /admin/backup/verify) while
// the public tree shipped 1.8.0 — nothing failed, so nobody noticed.
"use strict";
const test = require("node:test");
const assert = require("node:assert");
const fs = require("node:fs");
const path = require("node:path");

const LIB = __dirname;
const GATEWAY = path.join(LIB, "..");
const ROOT = path.join(GATEWAY, "..");

function read(p) { return fs.readFileSync(p, "utf8"); }

test("config, server fallback, and MCP serverInfo versions agree", () => {
  const config = JSON.parse(read(path.join(ROOT, "config.json")));
  assert.match(config.version, /^\d+\.\d+\.\d+$/, "config.json version shape");

  const server = read(path.join(GATEWAY, "server.js"));
  const fallback = server.match(/CONFIG\.version \|\| "(\d+\.\d+\.\d+)"/);
  assert.ok(fallback, "gateway/server.js: CONFIG.version fallback literal not found");
  assert.strictEqual(fallback[1], config.version,
    `gateway/server.js fallback ${fallback[1]} != config.json ${config.version}`);

  const ai = read(path.join(LIB, "ai.js"));
  const info = ai.match(/serverInfo: \{ name: "francobase", version: "(\d+\.\d+\.\d+)" \}/);
  assert.ok(info, "gateway/lib/ai.js: serverInfo version literal not found");
  assert.strictEqual(info[1], config.version,
    `gateway/lib/ai.js serverInfo ${info[1]} != config.json ${config.version}`);
});

test("backup-verify + CORS surface present in utility pack", () => {
  const utility = require("./utility");
  for (const name of ["verifyBackup", "backupStatus", "corsOrigin"]) {
    assert.strictEqual(typeof utility[name], "function",
      `gateway/lib/utility.js must export ${name}()`);
  }
  assert.ok(read(path.join(LIB, "utility.js")).includes("admin/backup/verify"),
    "gateway/lib/utility.js missing admin/backup/verify route");
});

test("storage modules present and non-empty", () => {
  for (const name of ["storage.js", "storage-plus.js"]) {
    const p = path.join(LIB, name);
    assert.ok(fs.existsSync(p) && fs.statSync(p).size > 0,
      `gateway/lib/${name} missing or empty`);
  }
});

test("no LAN/Tailscale addresses or credential literals in gateway code", () => {
  const patterns = [
    ["private 192.168.x", /192\.168\./],
    ["private 10.x", /\b10\.\d+\.\d+\.\d+\b/],
    ["private 172.16-31.x", /\b172\.(?:1[6-9]|2\d|3[01])\./],
    ["CGNAT/Tailscale 100.64-127.x", /\b100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./],
    ["tailscale reference", /tailscale/i],
    ["credential literal", /(?:api[_-]?key|secret|password)\s*[:=]\s*(["'])[^\s"']{8,}\1/i],
  ];
  const files = [];
  for (const dir of [GATEWAY, LIB]) {
    for (const name of fs.readdirSync(dir)) {
      if (name.endsWith(".js") && !name.endsWith(".test.js")) {
        files.push(path.join(dir, name));
      }
    }
  }
  assert.ok(files.length >= 10, "gateway scan found suspiciously few files");
  for (const file of files) {
    const src = read(file);
    for (const [label, re] of patterns) {
      assert.ok(!re.test(src),
        `${path.relative(ROOT, file)} contains ${label} — never ship LAN/creds to the hosted tree`);
    }
  }
});

test("hosted discovery routes declared in server.js", () => {
  const server = read(path.join(GATEWAY, "server.js"));
  for (const p of ["/agent.json", "/llms.txt", "/.well-known/agent.json"]) {
    assert.ok(server.includes(p), `gateway/server.js missing path literal ${p}`);
  }
});

test("agent.json and llms.txt present at repo root", () => {
  const agentPath = path.join(ROOT, "agent.json");
  const llmsPath = path.join(ROOT, "llms.txt");
  assert.ok(fs.existsSync(agentPath) && fs.statSync(agentPath).size > 0, "agent.json missing or empty at repo root");
  assert.ok(fs.existsSync(llmsPath) && fs.statSync(llmsPath).size > 0, "llms.txt missing or empty at repo root");
  const agent = JSON.parse(read(agentPath));
  assert.ok(!String(agent.llms_txt || "").includes("not yet"), "agent.json llms_txt still contains not-yet text");
});

test("server.js discovery block handles HEAD and if-none-match", () => {
  const server = read(path.join(GATEWAY, "server.js"));
  assert.ok(server.includes('"HEAD"'), "gateway/server.js missing HEAD handling");
  assert.ok(server.includes("if-none-match"), "gateway/server.js missing if-none-match handling");
});

test("Dockerfile copies discovery files into the image", () => {
  const dockerfile = read(path.join(ROOT, "Dockerfile"));
  for (const f of ["agent.json", "llms.txt"]) {
    assert.ok(
      new RegExp(`^COPY\\b[^\\n]*\\b${f.replace(".", "\\.")}\\b`, "m").test(dockerfile),
      `Dockerfile missing COPY for ${f} (hosted route would 404)`
    );
  }
});
