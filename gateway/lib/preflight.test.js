"use strict";
// Preflight checker guards. The load-bearing property is secret-safety:
// no env value may ever appear in problems, JSON, or the text report.
const test = require("node:test");
const assert = require("node:assert/strict");
const { parseEnvFile, checkPreflight, formatReport } = require("./preflight.js");

function goodEnv() {
  return {
    FB_JWT_SECRET: "JwtSecret_9fK2mQ7xR4vN8pL3wZ6tY1bH5cD0aS",
    FB_PG_SUPER_PASSWORD: "SuperPass_3aB7cD9eF2gH5jK8mN1pQ4rS6tV",
    FB_APP_DB_PASSWORD: "AppPass_7zX4cV9bN2mK5jH8gF1dS3aQ6wE0rT",
    FB_REPL_PASSWORD: "ReplPass_5tR8eW2qA9sD4fG7hJ1kL3zX6cV0bN",
    FB_AUTHENTICATOR_PASSWORD: "AuthPass_8uY3iO6pA1sD4fG7hJ9kL2zX5cV8bN",
    FB_CORS_ORIGINS: "https://app.example.com,https://admin.example.com",
    FB_DEMO: "0",
  };
}
const codes = (r) => r.problems.map((p) => p.code);

test("all-good env passes clean, production too", () => {
  for (const production of [false, true]) {
    const r = checkPreflight(goodEnv(), { production });
    assert.equal(r.ok, true);
    assert.deepEqual(r.summary, { fail: 0, warn: 0 });
  }
});

test("missing and empty secrets fail by name", () => {
  const env = goodEnv();
  delete env.FB_JWT_SECRET;
  env.FB_APP_DB_PASSWORD = "   ";
  const r = checkPreflight(env);
  assert.equal(r.ok, false);
  assert.deepEqual(
    r.problems.filter((p) => p.code === "missing").map((p) => p.name).sort(),
    ["FB_APP_DB_PASSWORD", "FB_JWT_SECRET"]);
});

test("placeholder from .env.example fails and never echoes", () => {
  const env = goodEnv();
  env.FB_PG_SUPER_PASSWORD = "change-me-superuser-password-32-plus-chars";
  const r = checkPreflight(env);
  assert.ok(codes(r).includes("placeholder"));
  assert.ok(!JSON.stringify(r).includes("change-me-superuser"));
  assert.ok(!formatReport(r).includes("change-me-superuser"));
});

test("short secret fails with length, not value", () => {
  const env = goodEnv();
  env.FB_REPL_PASSWORD = "DistinctiveShort9";
  const r = checkPreflight(env);
  const p = r.problems.find((x) => x.code === "too-short");
  assert.ok(p && p.message.includes("17"));
  assert.ok(!JSON.stringify(r).includes("DistinctiveShort9"));
});

test("non-URL-safe password fails; JWT secret only warns", () => {
  const env = goodEnv();
  env.FB_APP_DB_PASSWORD = "AppPass/with+symbols_9fK2mQ7xR4vN8pL3w";
  env.FB_JWT_SECRET = "Jwt!Secret#9fK2mQ7xR4vN8pL3wZ6tY1bH5c";
  const r = checkPreflight(env);
  const byName = Object.fromEntries(
    r.problems.filter((p) => p.code === "not-url-safe").map((p) => [p.name, p.level]));
  assert.deepEqual(byName, { FB_APP_DB_PASSWORD: "fail", FB_JWT_SECRET: "warn" });
  assert.ok(!JSON.stringify(r).includes("AppPass/with"));
});

test("reused secret value fails, naming both vars only", () => {
  const env = goodEnv();
  env.FB_REPL_PASSWORD = env.FB_APP_DB_PASSWORD;
  const r = checkPreflight(env);
  const p = r.problems.find((x) => x.code === "reused-secret");
  assert.ok(p && p.name === "FB_REPL_PASSWORD");
  assert.ok(p.message.includes("FB_APP_DB_PASSWORD"));
  assert.ok(!JSON.stringify(r).includes(env.FB_APP_DB_PASSWORD));
});

test("low-variety secret warns", () => {
  const env = goodEnv();
  env.FB_JWT_SECRET = "ababababababababababababababababab12";
  const r = checkPreflight(env);
  assert.ok(r.problems.some((p) => p.code === "low-variety" && p.level === "warn"));
});

test("CORS unset: warn in dev, fail in production", () => {
  const env = goodEnv();
  delete env.FB_CORS_ORIGINS;
  assert.equal(checkPreflight(env).ok, true);
  assert.ok(codes(checkPreflight(env)).includes("cors-unset"));
  const prod = checkPreflight(env, { production: true });
  assert.equal(prod.ok, false);
  assert.ok(prod.problems.some((p) => p.code === "cors-unset" && p.level === "fail"));
});

test("CORS wildcard: warn in dev, fail in production", () => {
  const env = goodEnv();
  env.FB_CORS_ORIGINS = "*";
  assert.ok(codes(checkPreflight(env)).includes("cors-wildcard"));
  assert.equal(checkPreflight(env, { production: true }).ok, false);
});

test("CORS invalid entries fail by index, entry text withheld", () => {
  const env = goodEnv();
  env.FB_CORS_ORIGINS =
    "https://ok.example.com,https://evil.example.com/some/path,not a url,,ftp://x.example.com";
  const r = checkPreflight(env);
  const bad = r.problems.filter((p) => p.code === "cors-invalid");
  assert.equal(bad.length, 4);
  assert.ok(bad[0].message.includes("entry 2"));
  assert.ok(!JSON.stringify(r).includes("evil.example.com"));
  assert.ok(!JSON.stringify(r).includes("not a url"));
});

test("CORS http non-localhost warns; localhost http is fine", () => {
  const env = goodEnv();
  env.FB_CORS_ORIGINS = "http://app.example.com,http://localhost:3000";
  const r = checkPreflight(env);
  assert.equal(r.problems.filter((p) => p.code === "cors-http").length, 1);
});

test("CORS duplicate origin warns", () => {
  const env = goodEnv();
  env.FB_CORS_ORIGINS = "https://app.example.com,https://app.example.com";
  assert.ok(codes(checkPreflight(env)).includes("cors-duplicate"));
});

test("demo warnings: invalid value, enabled in production", () => {
  const env = goodEnv();
  env.FB_DEMO = "yes";
  assert.ok(codes(checkPreflight(env)).includes("demo-invalid"));
  const env2 = goodEnv();
  delete env2.FB_DEMO;
  assert.ok(codes(checkPreflight(env2, { production: true })).includes("demo-enabled"));
  assert.ok(!codes(checkPreflight(env2)).includes("demo-enabled"));
});

test("PORT and DATABASE_URL validation without echoing", () => {
  const env = goodEnv();
  env.PORT = "99999";
  env.DATABASE_URL = "mysql://user:DistinctivePw9@db.example.com/app";
  const r = checkPreflight(env);
  assert.ok(codes(r).includes("port-invalid"));
  assert.ok(codes(r).includes("database-url-invalid"));
  assert.ok(!JSON.stringify(r).includes("DistinctivePw9"));

  const env2 = goodEnv();
  env2.DATABASE_URL = "postgres://user@db.example.com:5432/app?sslmode=disable";
  const r2 = checkPreflight(env2, { production: true });
  assert.ok(codes(r2).includes("database-url-no-password"));
  assert.ok(codes(r2).includes("database-url-ssl-disabled"));
});

test("suspicious Gemini key warns, never echoes", () => {
  const env = goodEnv();
  env.GEMINI_API_KEY = "your-key-here";
  const r = checkPreflight(env);
  assert.ok(codes(r).includes("gemini-key-suspicious"));
  assert.ok(!JSON.stringify(r).includes("your-key-here"));
});

test("parseEnvFile: quotes, export, comments, CRLF, BOM, duplicates", () => {
  const text = "\uFEFF# comment\r\nexport A=1\r\nB=\"two words\"\nC='three'\nA=last\n\nD = spaced \n";
  const { env, problems } = parseEnvFile(text);
  assert.deepEqual(env, { A: "last", B: "two words", C: "three", D: "spaced" });
  assert.deepEqual(problems.map((p) => p.code), ["env-duplicate"]);
});

test("parseEnvFile: malformed lines report number only", () => {
  const text = "GOOD=1\nTHIS LINE HAS DistinctiveSecret9\n9BAD=value\n";
  const { env, problems } = parseEnvFile(text);
  assert.deepEqual(env, { GOOD: "1" });
  assert.deepEqual(problems.map((p) => p.code), ["env-malformed", "env-bad-key"]);
  assert.ok(problems[0].message.includes("line 2"));
  assert.ok(!JSON.stringify(problems).includes("DistinctiveSecret9"));
});

test("non-object env fails closed; report shape is stable", () => {
  const r = checkPreflight(null, { production: true });
  assert.equal(r.ok, false);
  assert.ok(codes(r).includes("env-invalid"));
  const report = formatReport(r);
  assert.ok(report.startsWith("FrancoBase preflight: FAIL (production) - "));
  assert.ok(report.includes("FAIL [env-invalid] "));
  const pass = formatReport(checkPreflight(goodEnv()));
  assert.equal(pass, "FrancoBase preflight: PASS - 0 fail, 0 warn");
});

test("no secret value appears anywhere in a fully-broken report", () => {
  const env = goodEnv();
  env.FB_CORS_ORIGINS = "*";
  env.DATABASE_URL = "postgres://u:DistinctiveDbPw9@h/db";
  const r = checkPreflight(env, { production: true });
  const blob = JSON.stringify(r) + formatReport(r);
  for (const v of Object.values(goodEnv())) {
    if (v.length >= 8) assert.ok(!blob.includes(v), v);
  }
  assert.ok(!blob.includes("DistinctiveDbPw9"));
});

test("CLI: --file exit codes and secret-safety end to end", () => {
  const { spawnSync } = require("node:child_process");
  const { mkdtempSync, writeFileSync } = require("node:fs");
  const { tmpdir } = require("node:os");
  const { join } = require("node:path");
  const cli = join(__dirname, "../../bin/preflight.mjs");
  const dir = mkdtempSync(join(tmpdir(), "fb-preflight-"));
  const bad = join(dir, "bad.env");
  writeFileSync(bad, "FB_JWT_SECRET=change-me-to-a-long-random-secret-32-plus\n");
  const runBad = spawnSync(process.execPath, [cli, "--file", bad], { encoding: "utf8" });
  assert.equal(runBad.status, 1);
  assert.ok(runBad.stdout.includes("FAIL [placeholder] FB_JWT_SECRET"));
  assert.ok(!runBad.stdout.includes("change-me-to-a-long"));

  const missing = spawnSync(process.execPath,
    [cli, "--file", join(dir, "nope.env")], { encoding: "utf8" });
  assert.equal(missing.status, 2);

  const good = join(dir, "good.env");
  writeFileSync(good, Object.entries(goodEnv())
    .map(([k, v]) => `${k}=${v}`).join("\n") + "\n");
  const runGood = spawnSync(process.execPath,
    [cli, "--file", good, "--production", "--strict"], { encoding: "utf8" });
  assert.equal(runGood.status, 0, runGood.stdout + runGood.stderr);
  assert.ok(runGood.stdout.includes("PASS"));
});
