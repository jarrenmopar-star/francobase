#!/usr/bin/env node
// FrancoBase preflight CLI: validate .env before first boot.
// Flag is --file, NOT --env-file: Node itself intercepts --env-file before
// the script runs (verified: it errors "node: <path>: not found", exit 9).
// Exit 0 = pass, 1 = fail (or warn with --strict), 2 = usage/IO error.
// Env values are never printed, in any mode, including errors.
import { createRequire } from "node:module";
import { readFileSync, statSync } from "node:fs";

const require = createRequire(import.meta.url);
const { parseEnvFile, checkPreflight, formatReport } =
  require("../gateway/lib/preflight.js");

const USAGE = `Usage: node bin/preflight.mjs [--file PATH] [--production] [--strict] [--json]

Checks a FrancoBase .env before first boot: required secrets present,
random-looking, 32+ chars, URL-safe, not reused; CORS origins exact;
demo mode, PORT and DATABASE_URL sane. Values are never printed.

  --file PATH   env file to check (default: ./.env if it exists,
                    otherwise the current process environment)
  --production      stricter: unset/wildcard CORS fails, demo warns
  --strict          warnings also exit 1
  --json            machine-readable output
  --help            this text

Exit codes: 0 pass, 1 fail, 2 usage or file error.`;

const MAX_ENV_BYTES = 256 * 1024;

function usageError(message) {
  console.error(`preflight: ${message}\n\n${USAGE}`);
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

let env;
let parseProblems = [];
const extraProblems = [];

function loadEnvFile(path) {
  let st;
  try { st = statSync(path); } catch {
    console.error(`preflight: cannot read env file: ${path}`);
    process.exit(2);
  }
  if (!st.isFile()) {
    console.error(`preflight: env file is not a regular file: ${path}`);
    process.exit(2);
  }
  if (st.size > MAX_ENV_BYTES) {
    console.error(`preflight: env file is larger than 256KB: ${path}`);
    process.exit(2);
  }
  let text;
  try { text = readFileSync(path, "utf8"); } catch {
    console.error(`preflight: cannot read env file: ${path}`);
    process.exit(2);
  }
  const parsed = parseEnvFile(text);
  parseProblems = parsed.problems;
  return parsed.env;
}

if (envFile !== null) {
  env = loadEnvFile(envFile);
} else {
  let hasDotEnv = false;
  try { hasDotEnv = statSync(".env").isFile(); } catch { hasDotEnv = false; }
  if (hasDotEnv) {
    env = loadEnvFile(".env");
  } else {
    env = process.env;
    extraProblems.push({
      level: "warn", code: "no-env-file", name: null,
      message: "no ./.env found; checked the current process environment instead",
    });
  }
}

const result = checkPreflight(env, { production });
const problems = [...parseProblems, ...extraProblems, ...result.problems];
const summary = {
  fail: problems.filter((p) => p.level === "fail").length,
  warn: problems.filter((p) => p.level === "warn").length,
};
const merged = { ok: summary.fail === 0, production, problems, summary };

if (json) console.log(JSON.stringify(merged, null, 1));
else console.log(formatReport(merged));

process.exit(merged.ok && !(strict && summary.warn > 0) ? 0 : 1);
