#!/usr/bin/env node
// FrancoBase auth audit CLI: statically checks auth-related env
// (FB_SITE_URL, FB_AUTH_*, OAuth credentials/endpoint overrides,
// FB_RP_ID) before deploy. Exit 0 = pass, 1 = fail (or warn with
// --strict), 2 = usage/IO error. Env values are never printed.
import { createRequire } from "node:module";
import { readFileSync, statSync } from "node:fs";

const require = createRequire(import.meta.url);
const { parseEnvFile } = require("../gateway/lib/preflight.js");
const { auditAuthConfig, formatReport } =
  require("../gateway/lib/auth-audit.js");

const USAGE = `Usage: node bin/auth-audit.mjs [options]

Static audit of auth configuration: dev-link echo, email
confirmation, FB_SITE_URL, OAuth redirect allowlist prefix safety,
provider credentials and endpoint overrides, passkey RP ID.

  --file PATH    env file to audit (default: ./.env if it exists,
                 otherwise the current process environment)
  --production   stricter: dev links / plaintext-http auth URLs fail
  --strict       warnings also exit 1
  --json         machine-readable output
  --help         this text

Exit codes: 0 pass, 1 fail, 2 usage/file error. Env values are never
printed. Docs: docs/AUTH-AUDIT.md`;

const MAX_ENV_BYTES = 256 * 1024;

function usageError(message) {
  console.error(`auth-audit: ${message}\n\n${USAGE}`);
  process.exit(2);
}
function ioError(message) {
  console.error(`auth-audit: ${message}`);
  process.exit(2);
}

const args = process.argv.slice(2);
let envFile = null;
let production = false;
let strict = false;
let json = false;
for (let i = 0; i < args.length; i++) {
  const a = args[i];
  if (a === "--help" || a === "-h") { console.log(USAGE); process.exit(0); }
  else if (a === "--production") production = true;
  else if (a === "--strict") strict = true;
  else if (a === "--json") json = true;
  else if (a === "--file") {
    if (i + 1 >= args.length) usageError("--file needs a path");
    envFile = args[++i];
  } else usageError(`unknown argument: ${a}`);
}

function loadEnvFile(path) {
  let st;
  try { st = statSync(path); } catch {
    ioError(`cannot read env file: ${path}`);
  }
  if (!st.isFile()) ioError(`env file is not a regular file: ${path}`);
  if (st.size > MAX_ENV_BYTES) ioError(`env file is larger than 256KB: ${path}`);
  let text;
  try { text = readFileSync(path, "utf8"); } catch {
    ioError(`cannot read env file: ${path}`);
  }
  return parseEnvFile(text);
}

let env;
let extra = [];
if (envFile !== null) {
  const parsed = loadEnvFile(envFile);
  env = parsed.env;
  extra = parsed.problems;
} else {
  let hasDotEnv = false;
  try { hasDotEnv = statSync(".env").isFile(); } catch { hasDotEnv = false; }
  if (hasDotEnv) {
    const parsed = loadEnvFile(".env");
    env = parsed.env;
    extra = parsed.problems;
  } else {
    env = process.env;
    extra = [{
      level: "warn", code: "no-env-file", name: null,
      message: "no ./.env found; audited the current process " +
        "environment instead",
    }];
  }
}

const result = auditAuthConfig(env, { production });
const problems = [...extra, ...result.problems];
const summary = {
  fail: problems.filter((p) => p.level === "fail").length,
  warn: problems.filter((p) => p.level === "warn").length,
};
const out = {
  ok: summary.fail === 0,
  production,
  problems,
  truncated: result.truncated,
  summary,
};
if (json) console.log(JSON.stringify(out, null, 1));
else console.log(formatReport(out));
process.exit(summary.fail > 0 || (strict && summary.warn > 0) ? 1 : 0);
