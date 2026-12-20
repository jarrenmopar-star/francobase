// Hardening regression tests (stress test 2026-12-20).
// Run: node --test gateway/lib/hardening.test.js
"use strict";
const { test } = require("node:test");
const assert = require("node:assert");
const { safeBaseUrl } = require("./ai");
const { parse, tableOf } = require("./graphql");
const { cborDecode, parseAuthData } = require("./passkey");
const db = require("./db");
const { TEMPLATES } = require("./templates");
const { publicUser } = require("./auth");

// --- GraphQL parser: hostile input must error, never hang or overflow ---
test("graphql: unterminated block string throws (was infinite loop)", () => {
  assert.throws(() => parse('{ x(arg: """unterminated) }')({}), /unterminated block string/);
});
test("graphql: unterminated string throws", () => {
  assert.throws(() => parse('{ x(a: "abc) }')({}), /unterminated string/);
});
test("graphql: excessive nesting throws instead of overflowing", () => {
  const deep = "{ a { ".repeat(200) + "id" + " } }".repeat(200);
  assert.throws(() => parse(deep)({}), /nested too deeply/);
});
test("graphql: normal query with variables and alias still parses", () => {
  const r = parse("query Q($n: Int) { mine: notesCollection(first: $n) { edges { node { id } } } }")({ n: 5 });
  assert.strictEqual(r.fields[0].alias, "mine");
  assert.strictEqual(r.fields[0].args.first, 5);
});
test("graphql: tableOf maps pg_graphql field names", () => {
  assert.strictEqual(tableOf("notesCollection"), "notes");
  assert.strictEqual(tableOf("insertIntoBlogPostsCollection"), "blog_posts");
  assert.strictEqual(tableOf("deleteFromNotesCollection"), "notes");
});

// --- AI base URL: SSRF guard ---
test("ai: public https base allowed, trailing slash trimmed", () => {
  assert.strictEqual(safeBaseUrl("https://api.openai.com/v1/", false), "https://api.openai.com/v1");
});
test("ai: private, loopback, metadata and CGNAT bases rejected", () => {
  for (const u of ["https://127.0.0.1", "https://2130706433", "https://[::1]",
                   "https://169.254.169.254/latest", "https://metadata.google.internal",
                   "https://100.64.0.1", "https://10.0.0.5", "https://192.168.1.1",
                   "https://198.18.0.1", "http://api.openai.com"])
    assert.strictEqual(safeBaseUrl(u, false), null, u);
});
test("ai: credentials embedded in URL rejected", () => {
  assert.strictEqual(safeBaseUrl("https://user:pass@api.example.com", false), null);
});
test("ai: local base only when explicitly allowed", () => {
  assert.strictEqual(safeBaseUrl("http://localhost:11434/v1", false), null);
  assert.strictEqual(safeBaseUrl("http://localhost:11434/v1", true), "http://localhost:11434/v1");
});

// --- Passkey CBOR: malformed attestation must error cleanly ---
test("cbor: valid int, text, map decode", () => {
  assert.deepStrictEqual(cborDecode(Buffer.from([0x18, 0x2a])), [42, 2]);
  assert.deepStrictEqual(cborDecode(Buffer.from([0x62, 0x61, 0x62])), ["ab", 3]);
});
test("cbor: indefinite length, truncation and huge length rejected", () => {
  assert.throws(() => cborDecode(Buffer.from([0x5f, 0x42, 1, 2, 0xff])), /indefinite/);
  assert.throws(() => cborDecode(Buffer.from([0x62, 0x61])), /truncated/);
  assert.throws(() => cborDecode(Buffer.from([0x1a, 0x00])), /truncated/);
  assert.throws(() => cborDecode(Buffer.from([0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff])), /truncated/);
});
test("cbor: excessive nesting rejected", () => {
  const deep = Buffer.concat([Buffer.alloc(200, 0x81), Buffer.from([0x01])]);
  assert.throws(() => cborDecode(deep), /nested too deeply/);
});
test("passkey: short authenticator data rejected", () => {
  assert.throws(() => parseAuthData(Buffer.alloc(10)), /too short/);
});

// --- db literal helpers ---
test("db: lit escapes quotes, num accepts plain decimals only", () => {
  assert.strictEqual(db.lit("a'b"), "'a''b'");
  assert.strictEqual(db.lit(null), "NULL");
  assert.strictEqual(db.num("42"), "42");
  assert.strictEqual(db.num(-3.5), "-3.5");
  for (const bad of ["", null, undefined, true, "0x10", "1; DROP TABLE x", NaN])
    assert.throws(() => db.num(bad), /not a number/, String(bad));
});
test("db: ident rejects injection, accepts plain identifiers", () => {
  assert.strictEqual(db.ident("notes_2"), '"notes_2"');
  assert.throws(() => db.ident("x; DROP TABLE y"), /bad identifier/);
});

// --- Templates and user shape ---
test("templates: every template enables RLS with a policy", () => {
  const names = Object.keys(TEMPLATES);
  assert.ok(names.length >= 4, names.join(","));
  for (const [name, t] of Object.entries(TEMPLATES)) {
    assert.match(t.sql, /ENABLE ROW LEVEL SECURITY/, name);
    assert.match(t.sql, /CREATE POLICY/, name);
  }
});
test("auth: publicUser never leaks password hash", () => {
  const pu = publicUser({ id: "u1", email: "a@b.c", encrypted_password: "HASH",
    app_metadata: {}, user_metadata: {}, created_at: "2026-01-01" });
  assert.ok(!JSON.stringify(pu).includes("HASH"));
  assert.strictEqual(pu.email, "a@b.c");
});
