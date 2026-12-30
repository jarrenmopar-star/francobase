// Route-order regression guard (2026-12-29).
// The generic /storage block 404s every path it does not own, and it sat
// BEFORE the storage-plus block — so image render, TUS resumable uploads
// and S3 SigV4 (advertised since v1.4) were dead through the gateway in
// every copy, while lib-level tests stayed green. Specific prefixes must
// dispatch before the generic block that would swallow them; this test
// fails if anyone reorders them back.
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");

const src = readFileSync(join(__dirname, "..", "server.js"), "utf8");

function idx(needle) {
  const i = src.indexOf(needle);
  assert.notStrictEqual(i, -1, `missing dispatch marker: ${needle}`);
  return i;
}
function count(needle) {
  return src.split(needle).length - 1;
}

test("storage-plus dispatches before generic storage", () => {
  assert.ok(
    idx("storagePlusLib.handle") < idx("storageLib.handle"),
    "storagePlusLib must run before storageLib or render/TUS/S3 404");
});

test("passkey and phone/branches dispatch before generic auth", () => {
  assert.ok(idx("passkeyLib.handle") < idx("authLib.handle"));
  assert.ok(idx("branchesPhoneLib.handle") < idx("authLib.handle"));
});

test("utility (vectors/delete, doctor, csv) dispatches before generic admin/vectors", () => {
  assert.ok(idx("utilityLib.handle") < idx("adminLib.handle"));
});

test("generic admin block excludes the prefixes dispatched after it", () => {
  // functions/templates/cost blocks sit below adminLib; they stay
  // reachable only while the admin condition excludes their prefixes.
  assert.match(src, /!\[.functions., .templates., .cost., .branches.\]\.includes\(parts\[1\]\)/);
  assert.ok(idx("adminLib.handle") < idx("functionsLib.handle"));
  assert.ok(idx("adminLib.handle") < idx("templatesLib.handle"));
});

test("every parity lib is dispatched exactly once", () => {
  for (const lib of ["authLib", "storageLib", "storagePlusLib", "adminLib",
                     "aiLib", "functionsLib", "graphqlLib", "templatesLib",
                     "passkeyLib", "branchesPhoneLib", "utilityLib"]) {
    assert.strictEqual(count(`${lib}.handle`), 1, `${lib}.handle count`);
  }
});
