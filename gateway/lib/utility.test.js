"use strict";
const test = require("node:test");
const assert = require("node:assert");
const { parseCsv, toCsv, corsOrigin, capabilities, openApi } = require("./utility");

test("parseCsv handles quotes, commas, CRLF, BOM", () => {
  const { header, rows } = parseCsv("\uFEFFid,name,note\r\n1,\"a,b\",\"say \"\"hi\"\"\"\r\n2,plain,\r\n");
  assert.deepStrictEqual(header, ["id", "name", "note"]);
  assert.deepStrictEqual(rows, [["1", "a,b", 'say "hi"'], ["2", "plain", ""]]);
});
test("parseCsv rejects unterminated quotes, ragged rows, bad headers", () => {
  assert.throws(() => parseCsv('id\n"open'), /unterminated/);
  assert.throws(() => parseCsv("id,name\n1"), /fields/);
  assert.throws(() => parseCsv("Id;DROP\n1"), /identifiers/);
  assert.throws(() => parseCsv("id,id\n1,2"), /duplicate/);
});
test("toCsv neutralizes spreadsheet formulas unless raw", () => {
  const rows = [{ a: "=2+2", b: "@SUM(A1)", c: "safe", d: null, e: { x: 1 } }];
  const safe = toCsv(["a", "b", "c", "d", "e"], rows, false);
  assert.ok(safe.includes("'=2+2"));
  assert.ok(safe.includes("'@SUM(A1)"));
  const raw = toCsv(["a"], rows, true);
  assert.ok(raw.includes("\r\n=2+2\r\n"));
});
test("corsOrigin: permissive default, exact allowlist otherwise", () => {
  const req = { headers: { origin: "https://app.example.com" } };
  assert.strictEqual(corsOrigin(req, {}), "*");
  assert.strictEqual(corsOrigin(req, { FB_CORS_ORIGINS: "*" }), "*");
  assert.strictEqual(
    corsOrigin(req, { FB_CORS_ORIGINS: "https://app.example.com, https://x.test" }),
    "https://app.example.com");
  assert.strictEqual(
    corsOrigin({ headers: { origin: "https://app.example.com.evil.test" } },
      { FB_CORS_ORIGINS: "https://app.example.com" }),
    null);
  assert.strictEqual(corsOrigin({ headers: {} }, { FB_CORS_ORIGINS: "https://a.test" }), null);
});
test("capabilities reports provider booleans, never secret values", () => {
  const cap = capabilities(
    { FB_GOOGLE_CLIENT_ID: "id", FB_GOOGLE_CLIENT_SECRET: "shh", FB_CORS_ORIGINS: "https://a.test" },
    "1.7.0");
  assert.strictEqual(cap.version, "1.7.0");
  assert.strictEqual(cap.features.oauth.google, true);
  assert.strictEqual(cap.features.oauth.discord, false);
  assert.strictEqual(cap.security.cors, "allowlist");
  assert.ok(!JSON.stringify(cap).includes("shh"));
});
test("openapi documents utility + admin routes with auth", () => {
  const spec = openApi("1.7.0");
  assert.strictEqual(spec.openapi, "3.1.0");
  for (const p of ["/utility/capabilities", "/admin/doctor", "/admin/csv/import", "/vectors/delete"]) {
    assert.ok(spec.paths[p], p);
  }
  assert.ok(spec.paths["/admin/doctor"].get.security);
});
