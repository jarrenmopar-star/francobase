#!/usr/bin/env node
// FrancoBase doctor CLI: one gate over preflight (config), auth-audit
// (auth config), rls-audit and migration-audit (SQL), plus the hosted
// surface check when --surface is given (offline by default) and the
// storage bucket audit when --buckets=PATH is given. The
// env is loaded once and the identical values feed preflight and
// auth-audit; the SQL files are loaded once and the identical set feeds
// both SQL audits, so paired checks can never disagree about what was
// checked.
// Exit 0 = pass, 1 = fail (or warn with --strict), 2 = usage/IO error or
// a check that could not run. Env values are never printed.
import { createRequire } from "node:module";
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import { runChecks as runSurfaceChecks } from "./surface-check.mjs";

const require = createRequire(import.meta.url);
const { parseEnvFile, checkPreflight } = require("../gateway/lib/preflight.js");
const { auditAuthConfig } = require("../gateway/lib/auth-audit.js");
const { auditSqlFiles } = require("../gateway/lib/rls-audit.js");
const { auditMigrations } = require("../gateway/lib/migration-audit.js");
const { auditStorageConfig } = require("../gateway/lib/storage-audit.js");
const { runDoctor, doctorExitCode, formatReport, surfaceCheckResult } =
  require("../gateway/lib/doctor.js");

const USAGE = `Usage: node bin/doctor.mjs [options] [sql-file-or-dir ...]

One gate: preflight config check + auth config audit + RLS policy
audit + migration safety audit, one verdict. With no SQL paths, ./sql
is used when it exists; the SQL audits are skipped (loudly) otherwise.
Add --surface to also gate on the live hosted surface (health, agent
discovery, backup-verify gating, CORS) in the same verdict; without
it doctor makes no network requests. Add --buckets=PATH to also gate
on a storage bucket export (public-bucket size/mime policy).

  --file PATH    env file for preflight + auth-audit (default: ./.env
                 if it exists, otherwise the current process
                 environment)
  --production   stricter: unset/wildcard CORS fails, dev-link echo
                 and plaintext-http auth URLs fail
  --schema a,b   schemas for the RLS audit (default: public; repeatable)
  --force        RLS audit also warns when RLS is enabled but not FORCEd
  --surface[=URL] also run the hosted surface check (default URL:
                 https://francobase-render.onrender.com; expected
                 version from package.json). URL must be http(s)
                 with no credentials, query, or fragment
  --surface-timeout-ms N
                 per-request surface timeout, 1-120000 (default
                 15000; requires --surface)
  --buckets PATH bucket export JSON for the storage audit (also
                 --buckets=PATH; only checked when given, like
                 --surface, so existing CI verdicts do not change)
  --require-all  a skipped check fails the gate (for CI)
  --strict       warnings also exit 1
  --json         machine-readable output
  --help         this text

Exit codes: 0 pass, 1 fail, 2 usage/file error or a check that could
not run. Docs: docs/DOCTOR.md`;

const MAX_ENV_BYTES = 256 * 1024;
const MAX_FILE_BYTES = 5 * 1024 * 1024;
const MAX_FILES = 1000;

function usageError(message) {
  console.error(`doctor: ${message}\n\n${USAGE}`);
  process.exit(2);
}
function ioError(message) {
  console.error(`doctor: ${message}`);
  process.exit(2);
}

const args = process.argv.slice(2);
const paths = [];
let envFile = null;
let production = false;
let schemas = null;
let requireForce = false;
let requireAll = false;
let strict = false;
let json = false;
let surfaceUrl = null;
let surfaceTimeoutMs = null;
let bucketsPath = null;
for (let i = 0; i < args.length; i++) {
  const a = args[i];
  if (a === "--help" || a === "-h") { console.log(USAGE); process.exit(0); }
  else if (a === "--production") production = true;
  else if (a === "--force") requireForce = true;
  else if (a === "--require-all") requireAll = true;
  else if (a === "--strict") strict = true;
  else if (a === "--json") json = true;
  else if (a === "--surface" || a.startsWith("--surface=")) {
    if (surfaceUrl !== null) usageError("--surface given more than once");
    surfaceUrl = a === "--surface"
      ? "https://francobase-render.onrender.com"
      : a.slice("--surface=".length);
    if (!surfaceUrl) usageError("--surface= needs a URL");
  } else if (a === "--surface-timeout-ms" ||
             a.startsWith("--surface-timeout-ms=")) {
    if (surfaceTimeoutMs !== null) {
      usageError("--surface-timeout-ms given more than once");
    }
    let value;
    if (a === "--surface-timeout-ms") {
      if (i + 1 >= args.length) {
        usageError("--surface-timeout-ms needs a value");
      }
      value = args[++i];
    } else {
      value = a.slice("--surface-timeout-ms=".length);
    }
    if (!/^\d+$/.test(value)) {
      usageError(`invalid --surface-timeout-ms: ${value}`);
    }
    surfaceTimeoutMs = Number(value);
    if (surfaceTimeoutMs < 1 || surfaceTimeoutMs > 120000) {
      usageError("--surface-timeout-ms must be between 1 and 120000");
    }
  }
  else if (a === "--buckets" || a.startsWith("--buckets=")) {
    if (bucketsPath !== null) usageError("--buckets given more than once");
    if (a === "--buckets") {
      if (i + 1 >= args.length) usageError("--buckets needs a path");
      bucketsPath = args[++i];
    } else {
      bucketsPath = a.slice("--buckets=".length);
      if (!bucketsPath) usageError("--buckets= needs a path");
    }
  } else if (a === "--file") {
    if (i + 1 >= args.length) usageError("--file needs a path");
    envFile = args[++i];
  } else if (a === "--schema") {
    if (i + 1 >= args.length) usageError("--schema needs a value");
    schemas = (schemas || []).concat(
      args[++i].split(",").map((s) => s.trim()).filter(Boolean));
  } else if (a.startsWith("--schema=")) {
    schemas = (schemas || []).concat(
      a.slice("--schema=".length).split(",").map((s) => s.trim())
        .filter(Boolean));
  } else if (a.startsWith("-")) usageError(`unknown argument: ${a}`);
  else paths.push(a);
}
if (schemas !== null && schemas.length === 0) {
  usageError("--schema was empty");
}
if (surfaceTimeoutMs !== null && surfaceUrl === null) {
  usageError("--surface-timeout-ms requires --surface");
}
let surfaceBase = null;
if (surfaceUrl !== null) {
  let parsed;
  try { parsed = new URL(surfaceUrl); } catch {
    usageError(`invalid --surface URL: ${surfaceUrl}`);
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    usageError("--surface URL must be http or https");
  }
  if (parsed.username || parsed.password) {
    usageError("--surface URL must not carry credentials");
  }
  if (parsed.search || parsed.hash) {
    usageError("--surface URL must not carry a query or fragment");
  }
  surfaceBase = parsed.origin +
    (parsed.pathname === "/" ? "" : parsed.pathname.replace(/\/+$/, ""));
}

// --- preflight input (same contract as bin/preflight.mjs) ---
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

// Env loaded once; preflight and auth-audit see identical values.
// Parse problems and the no-env-file warning are reported by preflight
// only, so the same finding is never double-counted.
let envCache = null;
function loadEnvOnce() {
  if (envCache !== null) return envCache;
  if (envFile !== null) {
    const parsed = loadEnvFile(envFile);
    envCache = { env: parsed.env, extra: parsed.problems };
  } else {
    let hasDotEnv = false;
    try { hasDotEnv = statSync(".env").isFile(); } catch { hasDotEnv = false; }
    if (hasDotEnv) {
      const parsed = loadEnvFile(".env");
      envCache = { env: parsed.env, extra: parsed.problems };
    } else {
      envCache = {
        env: process.env,
        extra: [{
          level: "warn", code: "no-env-file", name: null,
          message: "no ./.env found; checked the current process " +
            "environment instead",
        }],
      };
    }
  }
  return envCache;
}

function withExtra(result, extra) {
  const problems = [...extra, ...result.problems];
  const summary = {
    fail: problems.filter((p) => p.level === "fail").length,
    warn: problems.filter((p) => p.level === "warn").length,
  };
  return { ok: summary.fail === 0, problems, summary };
}

function runPreflight() {
  const { env, extra } = loadEnvOnce();
  return withExtra(checkPreflight(env, { production }), extra);
}

function runAuthAudit() {
  const { env } = loadEnvOnce();
  return auditAuthConfig(env, { production });
}

// --- SQL input, loaded once for both audits ---
function loadSqlFiles(givenPaths) {
  const files = [];
  function addFile(path) {
    let st;
    try { st = statSync(path); } catch { ioError(`cannot read: ${path}`); }
    if (!st.isFile()) ioError(`not a regular file: ${path}`);
    if (st.size > MAX_FILE_BYTES) ioError(`file larger than 5MB: ${path}`);
    let text;
    try { text = readFileSync(path, "utf8"); } catch {
      ioError(`cannot read: ${path}`);
    }
    files.push({ name: path, text });
  }
  function walkDir(dir) {
    let entries;
    try { entries = readdirSync(dir, { withFileTypes: true }); } catch {
      ioError(`cannot read directory: ${dir}`);
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      const path = join(dir, entry.name);
      if (entry.isDirectory()) walkDir(path);
      else if (entry.isFile() && entry.name.toLowerCase().endsWith(".sql")) {
        addFile(path);
      }
      // Symlinks and non-.sql files inside a directory are skipped, never
      // followed: the audit covers exactly the tree you pointed at.
    }
  }
  for (const path of givenPaths) {
    let st;
    try { st = statSync(path); } catch { ioError(`cannot read: ${path}`); }
    if (st.isDirectory()) walkDir(path);
    else addFile(path);
  }
  if (files.length > MAX_FILES) {
    ioError(`more than ${MAX_FILES} SQL files; audit in batches`);
  }
  return files;
}

let sqlPaths = paths;
let sqlSource = "given paths";
if (sqlPaths.length === 0) {
  let hasSqlDir = false;
  try { hasSqlDir = statSync("sql").isDirectory(); } catch { hasSqlDir = false; }
  if (hasSqlDir) {
    sqlPaths = ["sql"];
    sqlSource = "./sql (auto-detected)";
  }
}
const sqlFiles = sqlPaths.length > 0 ? loadSqlFiles(sqlPaths) : [];
const sqlSkipReason = sqlPaths.length === 0
  ? "no SQL paths given and no ./sql directory"
  : `no .sql files found in ${sqlSource}`;

const checks = [
  { id: "preflight", title: "config preflight", run: runPreflight },
  { id: "auth-audit", title: "auth config audit", run: runAuthAudit },
  {
    id: "rls-audit",
    title: "RLS policy audit",
    run: () => sqlFiles.length === 0
      ? { skipped: true, reason: sqlSkipReason }
      : auditSqlFiles(sqlFiles, {
          schemas: schemas || ["public"], requireForce,
        }),
  },
  {
    id: "migration-audit",
    title: "migration safety audit",
    run: () => sqlFiles.length === 0
      ? { skipped: true, reason: sqlSkipReason }
      : auditMigrations(sqlFiles),
  },
];

// Storage buckets, only when an export is given (like --surface):
// bucket rows live in the database, so there is no file doctor can
// auto-detect, and existing --require-all CI must not start failing
// on a check nobody opted into. A missing/unreadable/invalid export
// is a usage/IO error (exit 2), never a silent skip.
if (bucketsPath !== null) {
  let st;
  try { st = statSync(bucketsPath); } catch {
    ioError(`cannot read bucket export: ${bucketsPath}`);
  }
  if (!st.isFile()) ioError(`bucket export is not a regular file: ${bucketsPath}`);
  if (st.size > 1024 * 1024) ioError(`bucket export is larger than 1MB: ${bucketsPath}`);
  let bucketInput;
  try {
    bucketInput = JSON.parse(readFileSync(bucketsPath, "utf8"));
  } catch {
    ioError(`bucket export is not valid JSON: ${bucketsPath}`);
  }
  checks.push({
    id: "storage-audit",
    title: "storage bucket audit",
    run: () => auditStorageConfig(bucketInput, { production }),
  });
}

// Hosted surface, only when asked: doctor stays offline by default.
// Expected version comes from this repo's package.json, the same source
// bin/surface-check.mjs defaults to, so the two can never disagree.
let surfaceExpectedVersion = null;
if (surfaceBase !== null) {
  try {
    const pkg = JSON.parse(readFileSync(
      new URL("../package.json", import.meta.url), "utf8"));
    if (typeof pkg.version === "string" && pkg.version) {
      surfaceExpectedVersion = pkg.version;
    }
  } catch { surfaceExpectedVersion = null; }
  let surfaceResult;
  try {
    surfaceResult = surfaceCheckResult(await runSurfaceChecks({
      baseUrl: surfaceBase,
      expectedVersion: surfaceExpectedVersion,
      timeoutMs: surfaceTimeoutMs ?? 15000,
    }));
  } catch {
    // Generic on purpose: the thrown text is never copied (same rule
    // as every other check), and unreachable means ERROR, not pass.
    surfaceResult = {
      ok: false,
      error: true,
      problems: [{
        level: "fail",
        code: "surface-unreachable",
        message: `hosted surface check could not run against ` +
          `${surfaceBase}; run bin/surface-check.mjs standalone ` +
          "for details",
      }],
      summary: { fail: 1, warn: 0 },
    };
  }
  checks.push({
    id: "surface",
    title: `hosted surface check (${surfaceBase})`,
    run: () => surfaceResult,
  });
}

const result = runDoctor(checks, { strict, requireAll });
result.sql = { source: sqlFiles.length > 0 ? sqlSource : null,
               files: sqlFiles.length };
if (surfaceBase !== null) {
  result.surface = { base: surfaceBase,
                     expectedVersion: surfaceExpectedVersion };
}
if (json) console.log(JSON.stringify(result, null, 1));
else {
  console.log(formatReport(result));
  if (sqlFiles.length > 0) {
    console.log(`SQL: ${sqlFiles.length} file(s) from ${sqlSource}, ` +
      "identical set fed to both audits");
  }
}
process.exit(doctorExitCode(result));
