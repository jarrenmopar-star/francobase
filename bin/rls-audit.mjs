#!/usr/bin/env node
// FrancoBase RLS audit CLI: statically audit migration SQL before it runs.
// Exit 0 = pass, 1 = fail (or warn with --strict), 2 = usage/IO error.
// No paths is a usage error, never a silent pass.
import { createRequire } from "node:module";
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";

const require = createRequire(import.meta.url);
const { auditSqlFiles, formatReport } = require("../gateway/lib/rls-audit.js");

const USAGE = `Usage: node bin/rls-audit.mjs [options] <file-or-dir> [...]

Audits migration SQL in the order given (directories: *.sql recursively,
sorted by path) for row-level-security gaps before the migrations run:
public tables without RLS, permissive USING (true) / implicit-true
policies, anon write policies/grants, views bypassing RLS, and
SECURITY DEFINER functions without a pinned search_path.

  --schema a,b   schemas to audit (default: public; repeatable)
  --force        also warn when RLS is enabled but not FORCEd
  --strict       warnings also exit 1
  --json         machine-readable output
  --help         this text

Exit codes: 0 pass, 1 fail, 2 usage or file error. Docs: docs/RLS-AUDIT.md`;

const MAX_FILE_BYTES = 5 * 1024 * 1024;
const MAX_FILES = 1000;

function usageError(message) {
  console.error(`rls-audit: ${message}\n\n${USAGE}`);
  process.exit(2);
}

const args = process.argv.slice(2);
const paths = [];
let schemas = null;
let requireForce = false;
let strict = false;
let json = false;
for (let i = 0; i < args.length; i++) {
  const a = args[i];
  if (a === "--help" || a === "-h") { console.log(USAGE); process.exit(0); }
  else if (a === "--force") requireForce = true;
  else if (a === "--strict") strict = true;
  else if (a === "--json") json = true;
  else if (a === "--schema") {
    if (i + 1 >= args.length) usageError("--schema needs a value");
    schemas = (schemas || []).concat(
      args[++i].split(",").map((s) => s.trim()).filter(Boolean));
  } else if (a.startsWith("--schema=")) {
    schemas = (schemas || []).concat(
      a.slice("--schema=".length).split(",").map((s) => s.trim()).filter(Boolean));
  } else if (a.startsWith("-")) usageError(`unknown argument: ${a}`);
  else paths.push(a);
}
if (paths.length === 0) usageError("no SQL files or directories given");
if (schemas !== null && schemas.length === 0) usageError("--schema was empty");

const files = [];
function addFile(path) {
  let st;
  try { st = statSync(path); } catch {
    console.error(`rls-audit: cannot read: ${path}`);
    process.exit(2);
  }
  if (!st.isFile()) {
    console.error(`rls-audit: not a regular file: ${path}`);
    process.exit(2);
  }
  if (st.size > MAX_FILE_BYTES) {
    console.error(`rls-audit: file larger than 5MB: ${path}`);
    process.exit(2);
  }
  let text;
  try { text = readFileSync(path, "utf8"); } catch {
    console.error(`rls-audit: cannot read: ${path}`);
    process.exit(2);
  }
  files.push({ name: path, text });
}
function walkDir(dir) {
  let entries;
  try { entries = readdirSync(dir, { withFileTypes: true }); } catch {
    console.error(`rls-audit: cannot read directory: ${dir}`);
    process.exit(2);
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
for (const path of paths) {
  let st;
  try { st = statSync(path); } catch {
    console.error(`rls-audit: cannot read: ${path}`);
    process.exit(2);
  }
  if (st.isDirectory()) walkDir(path);
  else addFile(path);
}
if (files.length === 0) usageError("no .sql files found in the given paths");
if (files.length > MAX_FILES) {
  console.error(`rls-audit: more than ${MAX_FILES} files; audit in batches`);
  process.exit(2);
}

const result = auditSqlFiles(files, {
  schemas: schemas || ["public"], requireForce,
});
if (json) console.log(JSON.stringify(result, null, 1));
else console.log(formatReport(result));
process.exit(result.ok && !(strict && result.summary.warn > 0) ? 0 : 1);
