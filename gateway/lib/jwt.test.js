// JWT unit tests. Run: node --test gateway/lib/jwt.test.js
"use strict";
const { test } = require("node:test");
const assert = require("node:assert");
const crypto = require("crypto");
const jwt = require("./jwt");

const SECRET = "test-secret-at-least-32-characters-long";

function craft(header, payload, secret = SECRET) {
  const h = Buffer.from(JSON.stringify(header)).toString("base64url");
  const p = Buffer.from(JSON.stringify(payload)).toString("base64url");
  const sig = crypto.createHmac("sha256", secret).update(h + "." + p).digest("base64url");
  return `${h}.${p}.${sig}`;
}

test("sign/verify round-trip", () => {
  const t = jwt.sign({ sub: "u1", role: "authenticated" }, SECRET, 3600);
  const claims = jwt.verify(t, SECRET);
  assert.strictEqual(claims.sub, "u1");
  assert.strictEqual(claims.role, "authenticated");
});

test("wrong secret rejected", () => {
  const t = jwt.sign({ sub: "u1" }, SECRET, 3600);
  assert.throws(() => jwt.verify(t, "other-secret-also-32-characters-long!"), /bad signature/);
});

test("expired rejected", () => {
  const t = jwt.sign({ sub: "u1" }, SECRET, -10);
  assert.throws(() => jwt.verify(t, SECRET), /expired/);
});

test("non-HS256 alg rejected even with valid HMAC", () => {
  const t = craft({ alg: "none", typ: "JWT" }, { sub: "u1", role: "service_role" });
  assert.throws(() => jwt.verify(t, SECRET), /unsupported alg/);
});

test("null/array payload rejected", () => {
  assert.throws(() => jwt.verify(craft({ alg: "HS256" }, null), SECRET), /malformed payload/);
  assert.throws(() => jwt.verify(craft({ alg: "HS256" }, [1, 2]), SECRET), /malformed payload/);
});

test("string exp rejected (no type coercion)", () => {
  const t = craft({ alg: "HS256" }, { sub: "u1", exp: "9999999999" });
  assert.throws(() => jwt.verify(t, SECRET), /malformed exp/);
});

test("future nbf rejected", () => {
  const t = craft({ alg: "HS256" }, { sub: "u1", nbf: Math.floor(Date.now() / 1000) + 3600 });
  assert.throws(() => jwt.verify(t, SECRET), /not yet valid/);
});

test("malformed tokens rejected", () => {
  assert.throws(() => jwt.verify("a.b", SECRET), /malformed/);
  assert.throws(() => jwt.verify(null, SECRET), /missing/);
  assert.throws(() => jwt.verify("x.y.z", SECRET));
});
