#!/usr/bin/env node
// FrancoBase storage audit CLI: statically checks a bucket export
// (storage.buckets rows as JSON, e.g. saved from
// GET /storage/v1/bucket) before deploy. Exit 0 = pass, 1 = fail
// (or warn with --strict), 2 = usage/IO error. Owner ids are never
// printed.
import { createRequire } from "node:module";
import { readFileSync, statSync } from "node:fs";

const require = createRequire(import.meta.url);
const { auditStorageConfig, formatReport } =
  require("../gateway/lib/storage-audit.js");

const USAGE = `Usage: node bin/storage-audit.mjs [options] <buckets.json | ->

Static audit of storage bucket configuration: public buckets with
no size limit or no mime allowlist, scriptable mime types
(text/html, image/svg+xml, ...) allowed in public buckets — public
objects are served inline with the stored Content-Type and no
CSP/nosniff guard, so that is stored XSS on the gateway origin —
the seeded "private" bucket made public, reserved/duplicate bucket
ids, and size limits above the 50MB hard cap that silently do
nothing. Input is a JSON array of bucket rows (id, name, public,
file_size_limit, allowed_mime_types, owner) or {"buckets": [...]}.

  --production   stricter: a public bucket with no size limit or
                 no mime allowlist fails instead of warning
  --strict       warnings also exit 1
  --json         machine-readable output
  --help         this text

Exit codes: 0 pass, 1 fail, 2 usage/file error. Owner ids are
never printed. Docs: docs/STORAGE-AUDIT.md`;

const MAX_BYTES = 1024 * 1024;

function usageError(message) {
  console.error(`storage-audit: ${message}\n\n${USAGE}`);
  process.exit(2);
}
function ioError(message) {
  console.error(`storage-audit: ${message}`);
  process.exit(2);
}

const args = process.argv.slice(2);
let path = null;
let production = false;
let strict = false;
let json = false;
for (const a of args) {
  if (a === "--help" || a === "-h") { console.log(USAGE); process.exit(0); }
  else if (a === "--production") production = true;
  else if (a === "--strict") strict = true;
  else if (a === "--json") json = true;
  else if (a.startsWith("--")) usageError(`unknown argument: ${a}`);
  else if (path !== null) usageError("exactly one bucket export path");
  else path = a;
}
if (path === null) usageError("a bucket export path (or - for stdin) is required");

let text;
if (path === "-") {
  try { text = readFileSync(0, "utf8"); } catch {
    ioError("cannot read bucket export from stdin");
  }
} else {
  let st;
  try { st = statSync(path); } catch {
    ioError(`cannot read bucket export: ${path}`);
  }
  if (!st.isFile()) ioError(`bucket export is not a regular file: ${path}`);
  if (st.size > MAX_BYTES) ioError(`bucket export is larger than 1MB: ${path}`);
  try { text = readFileSync(path, "utf8"); } catch {
    ioError(`cannot read bucket export: ${path}`);
  }
}
if (text.length > MAX_BYTES) ioError("bucket export is larger than 1MB");

let input;
try { input = JSON.parse(text); } catch {
  ioError("bucket export is not valid JSON");
}

const result = auditStorageConfig(input, { production });
if (json) console.log(JSON.stringify(result, null, 1));
else console.log(formatReport(result));
process.exit(result.ok && !(strict && result.summary.warn > 0) ? 0 : 1);
