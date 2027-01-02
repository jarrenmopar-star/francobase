"use strict";
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { auditAuthConfig, formatReport } = require("./auth-audit.js");

const GOOD = {
  FB_SITE_URL: "https://app.example.com",
  FB_AUTH_CONFIRM: "1",
  FB_AUTH_REDIRECT_ALLOWLIST: "https://app.example.com/,https://admin.example.com/app/",
  FB_GOOGLE_CLIENT_ID: "1234567890-abcdef.apps.googleusercontent.com",
  FB_GOOGLE_CLIENT_SECRET: "GOCSPX-real-looking-secret-value",
  FB_RP_ID: "example.com",
};
const codes = (r) => r.problems.map((p) => p.code);
const byCode = (r, code) => r.problems.find((p) => p.code === code);

test("clean production config passes with no problems", () => {
  const r = auditAuthConfig(GOOD, { production: true });
  assert.equal(r.ok, true);
  assert.deepEqual(r.problems, []);
  assert.deepEqual(r.summary, { fail: 0, warn: 0 });
});

test("dev links fail in production, warn in development", () => {
  const env = { ...GOOD, FB_AUTH_DEV_LINKS: "1" };
  const prod = auditAuthConfig(env, { production: true });
  assert.equal(prod.ok, false);
  assert.equal(byCode(prod, "dev-links-enabled").level, "fail");
  const dev = auditAuthConfig(env);
  assert.equal(dev.ok, true);
  assert.equal(byCode(dev, "dev-links-enabled").level, "warn");
});

test("non-1 flag values are flagged ineffective, not silently honored", () => {
  const r = auditAuthConfig(
    { ...GOOD, FB_AUTH_DEV_LINKS: "true", FB_AUTH_CONFIRM: "yes" },
    { production: true });
  assert.ok(codes(r).includes("dev-links-ineffective"));
  assert.ok(codes(r).includes("confirm-ineffective"));
  assert.ok(codes(r).includes("confirm-disabled"));
  assert.equal(r.ok, true); // warnings only: runtime ignores both
});

test("bare-origin redirect entry fails the prefix-boundary check", () => {
  // Runtime matching is startsWith(entry): this entry also accepts
  // https://app.example.com.evil.com/ and ...@evil.com redirects.
  const r = auditAuthConfig(
    { ...GOOD, FB_AUTH_REDIRECT_ALLOWLIST: "https://app.example.com" },
    { production: true });
  assert.equal(r.ok, false);
  const p = byCode(r, "redirect-prefix-boundary");
  assert.equal(p.level, "fail");
  assert.match(p.message, /entry 1/);
});

test("redirect entries: wildcard, userinfo, http, mid-path", () => {
  const r = auditAuthConfig({
    ...GOOD,
    FB_AUTH_REDIRECT_ALLOWLIST: [
      "https://*.example.com/",
      "https://app.example.com@evil.example/",
      "http://app.example.com/",
      "https://app.example.com/app",
    ].join(","),
  }, { production: true });
  assert.equal(byCode(r, "redirect-wildcard").level, "fail");
  assert.equal(byCode(r, "redirect-userinfo").level, "fail");
  assert.equal(byCode(r, "redirect-http").level, "fail");
  assert.equal(byCode(r, "redirect-path-prefix").level, "warn");
  assert.equal(r.ok, false);
  // http entry is only a warning outside production
  const dev = auditAuthConfig(
    { ...GOOD, FB_AUTH_REDIRECT_ALLOWLIST: "http://app.example.com/" });
  assert.equal(byCode(dev, "redirect-http").level, "warn");
  assert.equal(dev.ok, true);
});

test("site URL: unset warns, http/userinfo/query fail in production", () => {
  const unset = { ...GOOD };
  delete unset.FB_SITE_URL;
  delete unset.FB_RP_ID;
  assert.equal(byCode(auditAuthConfig(unset), "site-url-unset").level,
    "warn");
  const http = auditAuthConfig(
    { ...GOOD, FB_SITE_URL: "http://app.example.com" },
    { production: true });
  assert.equal(byCode(http, "site-url-http").level, "fail");
  const local = auditAuthConfig(
    { ...GOOD, FB_SITE_URL: "http://localhost:3000", FB_RP_ID: "localhost" },
    { production: true });
  assert.equal(byCode(local, "site-url-http"), undefined);
  const ui = auditAuthConfig(
    { ...GOOD, FB_SITE_URL: "https://user:pass@app.example.com" },
    { production: true });
  assert.equal(byCode(ui, "site-url-userinfo").level, "fail");
  const q = auditAuthConfig(
    { ...GOOD, FB_SITE_URL: "https://app.example.com/?x=1" },
    { production: true });
  assert.equal(byCode(q, "site-url-query").level, "fail");
});

test("OAuth endpoint override to a foreign host fails when enabled", () => {
  const r = auditAuthConfig(
    { ...GOOD, FB_GOOGLE_TOKEN_URL: "https://tokens.evil.example/token" },
    { production: true });
  assert.equal(r.ok, false);
  assert.equal(byCode(r, "oauth-endpoint-host").level, "fail");
  // Same override with the provider disabled is a warning, not a fail.
  const disabled = { ...GOOD, FB_GOOGLE_TOKEN_URL: "https://tokens.evil.example/token" };
  delete disabled.FB_GOOGLE_CLIENT_ID;
  delete disabled.FB_GOOGLE_CLIENT_SECRET;
  const r2 = auditAuthConfig(disabled, { production: true });
  assert.equal(byCode(r2, "oauth-endpoint-host").level, "warn");
  assert.equal(r2.ok, true);
  // Official-host override (the default spelled out) is clean.
  const official = auditAuthConfig(
    { ...GOOD, FB_GOOGLE_TOKEN_URL: "https://oauth2.googleapis.com/token" },
    { production: true });
  assert.deepEqual(official.problems, []);
});

test("OAuth plaintext endpoint and placeholder/short secrets", () => {
  const r = auditAuthConfig({
    ...GOOD,
    FB_GITHUB_CLIENT_ID: "Iv1.abc",
    FB_GITHUB_CLIENT_SECRET: "change-me-please",
    FB_GITHUB_TOKEN_URL: "http://github.com/login/oauth/access_token",
  }, { production: true });
  assert.equal(byCode(r, "oauth-secret-placeholder").level, "fail");
  assert.equal(byCode(r, "oauth-endpoint-http").level, "fail");
  const short = auditAuthConfig(
    { ...GOOD, FB_DISCORD_CLIENT_ID: "123", FB_DISCORD_CLIENT_SECRET: "abc123" },
    { production: true });
  assert.equal(byCode(short, "oauth-secret-short").level, "warn");
});

test("half-configured provider warns instead of silently disabling", () => {
  const env = { ...GOOD };
  delete env.FB_GOOGLE_CLIENT_SECRET;
  const r = auditAuthConfig(env, { production: true });
  assert.equal(byCode(r, "oauth-half-configured").level, "warn");
  assert.equal(r.ok, true);
});

test("RP ID must suffix-match the site host and be a bare domain", () => {
  const mismatch = auditAuthConfig(
    { ...GOOD, FB_RP_ID: "other.example.org" }, { production: true });
  assert.equal(byCode(mismatch, "rp-id-mismatch").level, "fail");
  const scheme = auditAuthConfig(
    { ...GOOD, FB_RP_ID: "https://app.example.com" },
    { production: true });
  assert.equal(byCode(scheme, "rp-id-format").level, "fail");
  const port = auditAuthConfig(
    { ...GOOD, FB_RP_ID: "app.example.com:443" }, { production: true });
  assert.equal(byCode(port, "rp-id-format").level, "fail");
  // Parent domain of the site host is the legitimate shared-RP case.
  const parent = auditAuthConfig(
    { ...GOOD, FB_RP_ID: "example.com" }, { production: true });
  assert.deepEqual(parent.problems, []);
});

test("env values never appear in problems or the report", () => {
  const secret = "GOCSPX-super-secret-value-12345";
  const r = auditAuthConfig({
    FB_SITE_URL: "https://user:hunter2pass@app.example.com",
    FB_AUTH_DEV_LINKS: "1",
    FB_GOOGLE_CLIENT_ID: "id",
    FB_GOOGLE_CLIENT_SECRET: secret,
    FB_GOOGLE_TOKEN_URL: "https://tokens.evil.example/token",
    FB_AUTH_REDIRECT_ALLOWLIST: "https://app.example.com",
  }, { production: true });
  const blob = JSON.stringify(r) + formatReport(r);
  assert.ok(!blob.includes(secret));
  assert.ok(!blob.includes("hunter2pass"));
  assert.ok(!blob.includes("evil.example"));
});

test("non-object env and non-string values fail soft, never throw", () => {
  for (const env of [null, undefined, 42, "nope",
                     { FB_SITE_URL: 123, FB_AUTH_DEV_LINKS: true }]) {
    const r = auditAuthConfig(env, { production: true });
    assert.equal(typeof r.ok, "boolean");
    assert.ok(Array.isArray(r.problems));
  }
});

test("problem list caps at 100 but summary counts everything", () => {
  const entries = Array.from({ length: 150 },
    (_, i) => `https://host${i}.example.com`).join(",");
  const r = auditAuthConfig(
    { ...GOOD, FB_AUTH_REDIRECT_ALLOWLIST: entries },
    { production: true });
  assert.equal(r.problems.length, 100);
  assert.equal(r.truncated, true);
  assert.equal(r.summary.fail, 150);
  assert.equal(r.ok, false);
});
