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

// ---------- backup integrity ----------
const fs = require("fs");
const os = require("os");
const path = require("path");
const crypto = require("crypto");
const { backupStatus, verifyBackup, parseManifest, handle } = require("./utility");

function fakeBackup({ manifest = '{"public.notes": 3, "auth.users": 2}',
  sidecar = true, ageMs = 0, manifestAgeMs = null, body = null } = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "fb-backup-"));
  const dump = body !== null ? body
    : Buffer.concat([Buffer.from([0x50,0x47,0x44,0x4d,0x50,1,15,0,4,8,1]),
        Buffer.from("fake-archive-body")]);
  fs.writeFileSync(path.join(dir, "latest.dump"), dump);
  if (manifest !== null) fs.writeFileSync(path.join(dir, "latest.counts.json"), manifest);
  if (sidecar) {
    const hex = crypto.createHash("sha256").update(dump).digest("hex");
    fs.writeFileSync(path.join(dir, "latest.dump.sha256"), `${hex}  latest.dump\n`);
  }
  const t = new Date(Date.now() - ageMs);
  fs.utimesSync(path.join(dir, "latest.dump"), t, t);
  if (manifest !== null) {
    const mt = new Date(Date.now() - (manifestAgeMs === null ? ageMs : manifestAgeMs));
    fs.utimesSync(path.join(dir, "latest.counts.json"), mt, mt);
  }
  const stub = path.join(dir, "pg_restore_stub.sh");
  fs.writeFileSync(stub, "#!/bin/sh\necho '; header'\necho '1; TABLE public notes'\n");
  fs.chmodSync(stub, 0o755);
  return { FB_BACKUP_DIR: dir, FB_PG_RESTORE: stub };
}
test("backupStatus: verified-shape backup is fresh, manifest totals exact", () => {
  const st = backupStatus(fakeBackup());
  assert.strictEqual(st.status, "fresh");
  assert.deepStrictEqual(st.problems, []);
  assert.strictEqual(st.header.archive_version, "1.15.0");
  assert.strictEqual(st.manifest.total_rows, 5);
});
test("verifyBackup: ok verdict with matching sha256 + TOC", async () => {
  const v = await verifyBackup(fakeBackup());
  assert.strictEqual(v.verdict, "ok");
  assert.strictEqual(v.ok, true);
  assert.strictEqual(v.toc.entries, 1);
  assert.ok(v.checks.every((c) => c.ok));
});
test("backupStatus: zero-byte and plain-SQL dumps are corrupt, never fresh", () => {
  assert.strictEqual(backupStatus(fakeBackup({ body: Buffer.alloc(0) })).status, "corrupt");
  const sql = backupStatus(fakeBackup({ body: Buffer.from("CREATE TABLE x();") }));
  assert.strictEqual(sql.status, "corrupt");
  assert.ok(sql.problems.includes("bad_magic"));
});
test("verifyBackup: sha256 mismatch is corrupt (bit-rot/tamper)", async () => {
  const env = fakeBackup();
  fs.appendFileSync(path.join(env.FB_BACKUP_DIR, "latest.dump"), "tamper");
  const v = await verifyBackup(env);
  assert.strictEqual(v.verdict, "corrupt");
  assert.ok(v.checks.find((c) => c.name === "sha256").detail.includes("MISMATCH"));
});
test("parseManifest: -1 sentinel excluded, invalid + duplicate keys caught", () => {
  const m = parseManifest('{"a": 5, "b": -1, "c": 1.5, "d": -9, "e": "x"}');
  assert.strictEqual(m.total_rows, 5);
  assert.deepStrictEqual(m.missing_tables, ["b"]);
  assert.deepStrictEqual(m.invalid_entries.sort(), ["c", "d", "e"]);
  assert.strictEqual(m.valid, false);
  assert.ok(parseManifest('{"a": 1, "a": 2}').invalid_entries.includes("manifest_duplicate_keys"));
  assert.strictEqual(parseManifest("[1,2]").valid, false);
  assert.strictEqual(parseManifest("not json").valid, false);
});
test("backupStatus: pairing mismatch, future mtime, stale, missing", () => {
  const paired = backupStatus(fakeBackup({ manifestAgeMs: 3 * 3600000 }));
  assert.strictEqual(paired.status, "degraded");
  assert.ok(paired.problems.includes("manifest_pairing_mismatch"));
  const future = backupStatus(fakeBackup({ ageMs: -3600000 }));
  assert.notStrictEqual(future.status, "fresh");
  assert.ok(future.problems.includes("future_mtime"));
  assert.strictEqual(backupStatus(fakeBackup({ ageMs: 30 * 3600000 })).status, "stale");
  assert.strictEqual(backupStatus({ FB_BACKUP_DIR: "/nonexistent-fb-dir" }).status, "missing");
  const noSidecar = backupStatus(fakeBackup({ sidecar: false }));
  assert.strictEqual(noSidecar.status, "degraded");
  assert.ok(noSidecar.problems.includes("sha256_sidecar_missing"));
});
test("verifyBackup: oversize cap degrades honestly, never silently passes", async () => {
  const env = fakeBackup();
  env.FB_BACKUP_VERIFY_MAX_BYTES = "1048576";
  fs.appendFileSync(path.join(env.FB_BACKUP_DIR, "latest.dump"),
    Buffer.alloc(2 * 1024 * 1024));
  const v = await verifyBackup(env);
  assert.notStrictEqual(v.verdict, "ok");
  assert.ok(v.checks.find((c) => c.name === "sha256").detail.includes("exceeds verify cap"));
});
test("handle: /admin/backup/verify is service_role only", async () => {
  const env = fakeBackup();
  const mk = (auth) => {
    let out = null;
    const helpers = { send: (res, status, body) => { out = { status, body }; },
      readJson: async () => ({}), db: {}, env, version: "1.7.0",
      requireAuth: () => { if (!auth) throw Object.assign(new Error("no"), { status: 403 }); return {}; } };
    return { helpers, get: () => out };
  };
  const denied = mk(false);
  await handle({ method: "GET", headers: {} }, {}, ["admin", "backup", "verify"],
    new URL("http://x/admin/backup/verify"), denied.helpers);
  assert.strictEqual(denied.get().status, 403);
  const allowed = mk(true);
  await handle({ method: "GET", headers: {} }, {}, ["admin", "backup", "verify"],
    new URL("http://x/admin/backup/verify"), allowed.helpers);
  assert.strictEqual(allowed.get().status, 200);
  assert.strictEqual(allowed.get().body.verdict, "ok");
});
