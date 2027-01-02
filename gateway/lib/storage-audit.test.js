"use strict";
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { auditStorageConfig, formatReport } = require("./storage-audit.js");

const GOOD = [
  { id: "avatars", name: "avatars", public: true,
    file_size_limit: 5 * 1024 * 1024,
    allowed_mime_types: ["image/png", "image/jpeg"], owner: "user-1" },
  { id: "private", name: "private", public: false,
    file_size_limit: null, allowed_mime_types: null, owner: null },
];
const codes = (r) => r.problems.map((p) => p.code);
const byCode = (r, code) => r.problems.find((p) => p.code === code);
const one = (bucket, opts) => auditStorageConfig([bucket], opts);

test("clean buckets pass in production, both export shapes", () => {
  for (const input of [GOOD, { buckets: GOOD }]) {
    const r = auditStorageConfig(input, { production: true });
    assert.equal(r.ok, true);
    assert.deepEqual(r.problems, []);
    assert.equal(r.buckets, 2);
  }
});

test("seeded defaults: public unlimited warns in dev, fails in prod", () => {
  const seeded = [
    { id: "public", name: "public", public: true,
      file_size_limit: null, allowed_mime_types: null, owner: null },
    { id: "private", name: "private", public: false,
      file_size_limit: null, allowed_mime_types: null, owner: null },
  ];
  const dev = auditStorageConfig(seeded);
  assert.equal(dev.ok, true);
  assert.deepEqual(codes(dev).sort(),
    ["public-bucket-any-mime", "public-bucket-no-size-limit"]);
  const prod = auditStorageConfig(seeded, { production: true });
  assert.equal(prod.ok, false);
  assert.equal(prod.summary.fail, 2);
});

test("scriptable mime on a public bucket fails; private is fine", () => {
  for (const mime of ["text/html", "image/svg+xml",
                      "application/xhtml+xml", "text/javascript"]) {
    const r = one({ id: "pages", public: true, file_size_limit: 1024,
                    allowed_mime_types: [mime], owner: "u" });
    assert.equal(r.ok, false, mime);
    assert.equal(byCode(r, "public-bucket-scriptable-mime").level, "fail");
  }
  const priv = one({ id: "pages", public: false, file_size_limit: 1024,
                     allowed_mime_types: ["text/html"], owner: "u" });
  assert.equal(priv.ok, true);
  assert.deepEqual(priv.problems, []);
});

test("wildcard mime fails public, warns private; broad types warn", () => {
  const pub = one({ id: "a", public: true, file_size_limit: 1,
                    allowed_mime_types: ["*/*"] });
  assert.equal(byCode(pub, "bucket-mime-wildcard").level, "fail");
  const priv = one({ id: "a", public: false, file_size_limit: 1,
                     allowed_mime_types: ["*/*"] });
  assert.equal(byCode(priv, "bucket-mime-wildcard").level, "warn");
  assert.equal(priv.ok, true);
  for (const broad of ["text/*", "image/*"]) {
    const r = one({ id: "a", public: true, file_size_limit: 1,
                    allowed_mime_types: [broad] });
    assert.equal(byCode(r, "public-bucket-broad-mime").level, "warn", broad);
  }
  const ok = one({ id: "a", public: true, file_size_limit: 1,
                   allowed_mime_types: ["audio/*"] });
  assert.deepEqual(ok.problems, []);
});

test("malformed mime entries fail closed", () => {
  for (const entry of ["png", "image/png; charset=utf-8", " image/png",
                       "Image/PNG", "*", "", 42, null]) {
    const r = one({ id: "a", public: false, file_size_limit: 1,
                    allowed_mime_types: [entry] });
    assert.equal(r.ok, false, JSON.stringify(entry));
    assert.ok(byCode(r, "bucket-mime-entry-invalid"), JSON.stringify(entry));
  }
  const notList = one({ id: "a", public: false, allowed_mime_types: "image/png" });
  assert.ok(byCode(notList, "bucket-mime-not-a-list"));
});

test("public flag must be a real boolean, never coerced", () => {
  for (const value of ["false", "true", 0, 1, null]) {
    const r = one({ id: "a", public: value, file_size_limit: 1,
                    allowed_mime_types: ["image/png"] });
    assert.equal(r.ok, false, JSON.stringify(value));
    assert.ok(byCode(r, "bucket-public-not-boolean"));
  }
  const missing = one({ id: "a", file_size_limit: 1,
                        allowed_mime_types: ["image/png"] });
  assert.equal(byCode(missing, "bucket-public-missing").level, "warn");
  assert.equal(missing.ok, true);
});

test("private made public fails; sensitive public names warn", () => {
  const priv = one({ id: "private", public: true, file_size_limit: 1,
                     allowed_mime_types: ["image/png"] });
  assert.equal(byCode(priv, "private-bucket-public").level, "fail");
  for (const id of ["user-backups", "internal-docs", "secret-files"]) {
    const r = one({ id, public: true, file_size_limit: 1,
                    allowed_mime_types: ["image/png"] });
    assert.equal(byCode(r, "sensitive-bucket-public").level, "warn", id);
  }
  const flipped = one({ id: "public", public: false, file_size_limit: 1,
                        allowed_mime_types: ["image/png"] });
  assert.equal(byCode(flipped, "public-bucket-private").level, "warn");
});

test("size limit: invalid fails, above hard cap warns ineffective", () => {
  for (const limit of [0, -1, 1.5, "5242880", NaN, true]) {
    const r = one({ id: "a", public: false, file_size_limit: limit,
                    allowed_mime_types: null });
    assert.equal(r.ok, false, String(limit));
    assert.ok(byCode(r, "bucket-size-limit-invalid"), String(limit));
  }
  const big = one({ id: "a", public: false,
                    file_size_limit: 500 * 1024 * 1024,
                    allowed_mime_types: null });
  assert.equal(byCode(big, "bucket-size-limit-ineffective").level, "warn");
  const atCap = one({ id: "a", public: false,
                      file_size_limit: 50 * 1024 * 1024,
                      allowed_mime_types: null });
  assert.deepEqual(atCap.problems, []);
});

test("ids: invalid, reserved, duplicate and case-collision fail", () => {
  for (const id of ["", "..", "a..b", "-lead", "has space", "x".repeat(64), 7]) {
    const r = one({ id, public: false });
    assert.ok(byCode(r, "bucket-id-invalid"), JSON.stringify(id));
  }
  for (const id of ["list", "sign", "move", "copy", "upload", "admin", "v1"]) {
    const r = one({ id, public: false });
    assert.ok(byCode(r, "bucket-id-reserved"), id);
  }
  const dup = auditStorageConfig([
    { id: "docs", public: false }, { id: "docs", public: false }]);
  assert.ok(byCode(dup, "bucket-id-duplicate"));
  const cased = auditStorageConfig([
    { id: "Docs", public: false }, { id: "docs", public: false }]);
  assert.ok(byCode(cased, "bucket-id-duplicate"));
  assert.match(byCode(cased, "bucket-id-duplicate").message, /only by case/);
});

test("malformed exports fail closed, empty export only warns", () => {
  for (const input of [null, "buckets", 42, {}, { buckets: "x" }]) {
    const r = auditStorageConfig(input);
    assert.equal(r.ok, false, JSON.stringify(input));
    assert.ok(byCode(r, "buckets-not-a-list"));
  }
  const empty = auditStorageConfig([]);
  assert.equal(empty.ok, true);
  assert.equal(byCode(empty, "no-buckets").level, "warn");
  const row = auditStorageConfig(["avatars", null]);
  assert.equal(row.summary.fail, 2);
  assert.ok(codes(row).every((c) => c === "bucket-not-an-object"));
  const many = auditStorageConfig(
    Array.from({ length: 1001 }, (_, i) => ({ id: `b${i}`, public: false })));
  assert.ok(byCode(many, "too-many-buckets"));
});

test("owner values never appear in the report; ids cannot forge lines", () => {
  const r = auditStorageConfig([
    { id: "evil\nFAIL [forged] x", public: true, owner: "owner-secret-123",
      file_size_limit: null, allowed_mime_types: null },
    { id: "ok", public: false, owner: 123 },
  ], { production: true });
  const report = formatReport(r);
  assert.ok(!report.includes("owner-secret-123"));
  assert.ok(!report.split("\n").some((l) => l.startsWith("FAIL [forged]")));
  assert.ok(byCode(r, "bucket-owner-invalid"));
  assert.match(report, /^FrancoBase storage audit: FAIL/);
});

test("problem list caps at 100 but summary counts everything", () => {
  const buckets = Array.from({ length: 60 }, (_, i) => ({
    id: `pub${i}`, public: true, file_size_limit: null,
    allowed_mime_types: null,
  }));
  const r = auditStorageConfig(buckets, { production: true });
  assert.equal(r.summary.fail, 120);
  assert.equal(r.problems.length, 100);
  assert.equal(r.truncated, true);
  assert.match(formatReport(r), /truncated at 100/);
});
