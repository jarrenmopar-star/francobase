"use strict";
// Preflight config checker: validates a self-host .env BEFORE first boot so
// placeholder/short/reused secrets and unsafe CORS are caught by the operator
// instead of discovered in production. Secret-safety contract: problem
// messages name variables and line/index numbers only — env VALUES are never
// copied into problems, reports, or errors, so output is safe to paste into
// an issue or chat. Pure functions, no I/O, zero dependencies.

const SECRET_VARS = [
  "FB_JWT_SECRET",
  "FB_PG_SUPER_PASSWORD",
  "FB_APP_DB_PASSWORD",
  "FB_REPL_PASSWORD",
  "FB_AUTHENTICATOR_PASSWORD",
];
// Passwords end up inside connection URLs, so .env.example requires them
// URL-safe. The JWT secret never does, so the same finding is only a warning.
const PASSWORD_VARS = SECRET_VARS.filter((n) => n !== "FB_JWT_SECRET");

const PLACEHOLDER_MARKERS = [
  "change-me", "changeme", "placeholder", "example", "your-",
  "todo", "xxxx", "password123", "letmein", "default",
];
const MIN_SECRET_LENGTH = 32;
const MAX_PROBLEMS = 100;
const URL_SAFE = /^[A-Za-z0-9_-]+$/;
const KEY_NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;

function problem(level, code, name, message) {
  return { level, code, name: name || null, message };
}

function isPlaceholder(value) {
  const v = value.toLowerCase();
  return PLACEHOLDER_MARKERS.some((m) => v.includes(m));
}

// Parse .env text. Malformed lines report their line number ONLY: the line
// itself may hold a secret, so it is never echoed.
function parseEnvFile(text) {
  const env = {};
  const problems = [];
  const src = String(text == null ? "" : text).replace(/^\uFEFF/, "");
  const lines = src.split(/\r\n|\r|\n/);
  lines.forEach((raw, i) => {
    const lineNo = i + 1;
    const line = raw.trim();
    if (!line || line.startsWith("#")) return;
    const body = line.startsWith("export ") ? line.slice(7).trimStart() : line;
    const eq = body.indexOf("=");
    if (eq === -1) {
      problems.push(problem("fail", "env-malformed", null,
        `line ${lineNo} is not KEY=VALUE (content withheld)`));
      return;
    }
    const key = body.slice(0, eq).trim();
    if (!KEY_NAME.test(key)) {
      problems.push(problem("fail", "env-bad-key", null,
        `line ${lineNo} has an invalid variable name (content withheld)`));
      return;
    }
    let value = body.slice(eq + 1).trim();
    if (value.length >= 2 &&
        ((value[0] === '"' && value.endsWith('"')) ||
         (value[0] === "'" && value.endsWith("'")))) {
      value = value.slice(1, -1);
    }
    if (Object.prototype.hasOwnProperty.call(env, key)) {
      problems.push(problem("warn", "env-duplicate", key,
        `line ${lineNo} redefines ${key}; the last value wins`));
    }
    env[key] = value;
  });
  return { env, problems };
}

function readVar(env, name) {
  const v = env[name];
  if (v === null || v === undefined) return null;
  return String(v);
}

function checkSecrets(env, problems) {
  const seen = new Map(); // value -> first var name (values stay in-memory)
  for (const name of SECRET_VARS) {
    const raw = readVar(env, name);
    const value = raw === null ? "" : raw.trim();
    if (!value) {
      problems.push(problem("fail", "missing", name,
        `${name} is missing or empty; set a random ${MIN_SECRET_LENGTH}+ character value`));
      continue;
    }
    if (isPlaceholder(value)) {
      problems.push(problem("fail", "placeholder", name,
        `${name} still holds a placeholder value; replace it with a random secret`));
    }
    if (value.length < MIN_SECRET_LENGTH) {
      problems.push(problem("fail", "too-short", name,
        `${name} is ${value.length} characters; use at least ${MIN_SECRET_LENGTH}`));
    }
    if (!URL_SAFE.test(value)) {
      const isPassword = PASSWORD_VARS.includes(name);
      problems.push(problem(isPassword ? "fail" : "warn", "not-url-safe", name,
        `${name} contains characters outside A-Za-z0-9-_` +
        (isPassword ? "; passwords must be URL-safe" : "")));
    }
    if (new Set(value).size < 10) {
      problems.push(problem("warn", "low-variety", name,
        `${name} uses fewer than 10 distinct characters; it looks non-random`));
    }
    if (seen.has(value)) {
      problems.push(problem("fail", "reused-secret", name,
        `${name} reuses the same value as ${seen.get(value)}; give each secret its own value`));
    } else {
      seen.set(value, name);
    }
  }
}

function checkCors(env, production, problems) {
  const raw = readVar(env, "FB_CORS_ORIGINS");
  const value = raw === null ? "" : raw.trim();
  if (!value) {
    problems.push(problem(production ? "fail" : "warn", "cors-unset",
      "FB_CORS_ORIGINS",
      "FB_CORS_ORIGINS is unset, so CORS is permissive; set exact frontend origins" +
      (production ? " before going to production" : " for production")));
    return;
  }
  const entries = value.split(",").map((e) => e.trim());
  const seen = new Set();
  entries.forEach((entry, i) => {
    const at = `FB_CORS_ORIGINS entry ${i + 1}`;
    if (entry === "*") {
      problems.push(problem(production ? "fail" : "warn", "cors-wildcard",
        "FB_CORS_ORIGINS",
        `${at} is "*", which allows any website to call this API from a browser`));
      return;
    }
    let url = null;
    try { url = new URL(entry); } catch { url = null; }
    const bad = !entry || !url ||
      (url.protocol !== "http:" && url.protocol !== "https:") ||
      !url.host || entry.includes("*") ||
      (url.pathname !== "/" && url.pathname !== "") ||
      url.search || url.hash || url.username || url.password;
    if (bad) {
      // Index only: the entry text is operator input we do not echo back.
      problems.push(problem("fail", "cors-invalid", "FB_CORS_ORIGINS",
        `${at} is not an exact origin like https://app.example.com (entry withheld)`));
      return;
    }
    if (seen.has(entry)) {
      problems.push(problem("warn", "cors-duplicate", "FB_CORS_ORIGINS",
        `${at} duplicates an earlier origin`));
    }
    seen.add(entry);
    const local = ["localhost", "127.0.0.1", "[::1]", "::1"].includes(url.hostname);
    if (url.protocol === "http:" && !local) {
      problems.push(problem("warn", "cors-http", "FB_CORS_ORIGINS",
        `${at} uses http:// for a non-localhost host; browsers will block it from https pages`));
    }
  });
}

function checkOptional(env, production, problems) {
  const demo = readVar(env, "FB_DEMO");
  if (demo !== null && demo.trim() !== "") {
    const d = demo.trim();
    if (d !== "0" && d !== "1") {
      problems.push(problem("warn", "demo-invalid", "FB_DEMO",
        'FB_DEMO should be "0" or "1"'));
    }
  }
  if (production && (demo === null || demo.trim() !== "0")) {
    problems.push(problem("warn", "demo-enabled", "FB_DEMO",
      "FB_DEMO is not 0, so the dashboard demo session stays enabled in production"));
  }

  const gemini = readVar(env, "GEMINI_API_KEY");
  if (gemini !== null && gemini.trim() !== "") {
    const g = gemini.trim();
    if (isPlaceholder(g) || g.length < 10) {
      problems.push(problem("warn", "gemini-key-suspicious", "GEMINI_API_KEY",
        "GEMINI_API_KEY looks like a placeholder or is too short; text vector search will fail"));
    }
  }

  const port = readVar(env, "PORT");
  if (port !== null && port.trim() !== "") {
    const p = port.trim();
    if (!/^\d+$/.test(p) || Number(p) < 1 || Number(p) > 65535) {
      problems.push(problem("fail", "port-invalid", "PORT",
        "PORT must be an integer between 1 and 65535"));
    }
  }

  const db = readVar(env, "DATABASE_URL");
  if (db !== null && db.trim() !== "") {
    let url = null;
    try { url = new URL(db.trim()); } catch { url = null; }
    if (!url || (url.protocol !== "postgres:" && url.protocol !== "postgresql:") || !url.host) {
      problems.push(problem("fail", "database-url-invalid", "DATABASE_URL",
        "DATABASE_URL is not a postgres:// URL with a host (value withheld)"));
    } else {
      if (!url.password) {
        problems.push(problem("warn", "database-url-no-password", "DATABASE_URL",
          "DATABASE_URL carries no password"));
      }
      if (production && url.searchParams.get("sslmode") === "disable") {
        problems.push(problem("warn", "database-url-ssl-disabled", "DATABASE_URL",
          "DATABASE_URL sets sslmode=disable in production"));
      }
    }
  }
}

function checkPreflight(env, opts) {
  const production = Boolean(opts && opts.production);
  const problems = [];
  let source = env;
  if (!source || typeof source !== "object" || Array.isArray(source)) {
    problems.push(problem("fail", "env-invalid", null,
      "no environment object was provided to check"));
    source = {};
  }
  checkSecrets(source, problems);
  checkCors(source, production, problems);
  checkOptional(source, production, problems);

  let capped = problems;
  if (problems.length > MAX_PROBLEMS) {
    capped = problems.slice(0, MAX_PROBLEMS);
    capped.push(problem("warn", "problems-truncated", null,
      `more than ${MAX_PROBLEMS} problems found; list truncated`));
  }
  const summary = {
    fail: capped.filter((p) => p.level === "fail").length,
    warn: capped.filter((p) => p.level === "warn").length,
  };
  return { ok: summary.fail === 0, production, problems: capped, summary };
}

function formatReport(result) {
  const head = `FrancoBase preflight: ${result.ok ? "PASS" : "FAIL"}` +
    (result.production ? " (production)" : "") +
    ` - ${result.summary.fail} fail, ${result.summary.warn} warn`;
  const lines = result.problems.map((p) =>
    `${p.level.toUpperCase()} [${p.code}] ${p.name ? `${p.name}: ` : ""}${p.message}`);
  return [head, ...lines].join("\n");
}

module.exports = {
  SECRET_VARS, PASSWORD_VARS, parseEnvFile, checkPreflight, formatReport,
};
