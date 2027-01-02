"use strict";
// Storage config audit: statically checks a bucket export (the
// storage.buckets rows from migration 014, as returned by
// GET /storage/v1/bucket: id, name, public, file_size_limit,
// allowed_mime_types, owner) BEFORE it reaches production, the same
// way auth-audit checks auth env. It exists because bucket rows are
// the whole storage security policy and two defaults are sharp:
//
// - A public bucket serves objects with NO auth at
//   /storage/v1/object/public/:bucket/*path, with the stored mime
//   type as Content-Type and no Content-Security-Policy / nosniff /
//   disposition guard (storage.js serveObject). Upload mime is
//   caller-supplied, so the bucket's allowed_mime_types is the only
//   gate: a public bucket that allows text/html or image/svg+xml
//   (or everything, the seeded default) is stored XSS on the
//   gateway origin for anyone who can upload.
// - file_size_limit NULL does not mean unlimited, it means the
//   50MB BODY_LIMIT hard cap (storage.js checkBucketLimits) — and a
//   limit above that cap is silently ineffective, so operators who
//   "raised" it changed nothing.
//
// Input is data, never code: plain JSON values only, bucket ids and
// mime types are the only values copied into problems (owner ids
// never are), and every message is control-character clean so a
// hostile export cannot forge report lines. Pure, zero dependencies.

const MAX_PROBLEMS = 100;
const MAX_BUCKETS = 1000;
// Mirrors storage.js: BODY_LIMIT hard cap and RESERVED_BUCKETS route
// names that shadow /storage/v1/<name> endpoints.
const BODY_LIMIT = 50 * 1024 * 1024;
const RESERVED_BUCKETS = new Set(
  ["list", "sign", "move", "copy", "upload", "admin", "v1"]);
// Mime types a browser executes or renders as active content when
// served inline from the gateway origin.
const SCRIPTABLE_MIME = new Set([
  "text/html",
  "application/xhtml+xml",
  "image/svg+xml",
  "text/javascript",
  "application/javascript",
  "text/x-html",
]);
// Bucket ids that read as non-public; making one public is almost
// always a mistake, and "private" made public contradicts the seed.
const SENSITIVE_NAME =
  /(^|[-_.])(private|secret|secrets|backup|backups|internal|admin|token|tokens|password|credentials?|confidential)([-_.]|$)/i;

function problem(level, code, name, message) {
  return { level, code, name: name || null, message };
}

// Ids/mime values copied into the report are length-capped and
// stripped of control characters (report-line forgery guard).
function clean(value) {
  return String(value).replace(/[\u0000-\u001f\u007f]/g, "?").slice(0, 80);
}

function validBucketId(id) {
  return typeof id === "string" &&
    /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}$/.test(id) && !id.includes("..");
}

// One allowed_mime_types entry: "type/subtype" or "type/*", the only
// shapes storage.js checkBucketLimits can ever match. Anything else
// (parameters, bare "*", whitespace) silently matches nothing, which
// reads as protection that is not there.
function mimeEntryKind(entry) {
  if (typeof entry !== "string") return "invalid";
  const e = entry.trim().toLowerCase();
  // Whitespace or uppercase entries never match the lowercase mime
  // the gateway stores, so they are dead entries, not protection.
  if (e !== entry) return "invalid";
  if (e === "*/*") return "wildcard";
  if (/^[a-z0-9][a-z0-9!#$&^_.+-]*\/\*$/.test(e)) return "type-wildcard";
  if (/^[a-z0-9][a-z0-9!#$&^_.+-]*\/[a-z0-9][a-z0-9!#$&^_.+-]*$/.test(e)) {
    return "exact";
  }
  return "invalid";
}

// input: array of bucket rows, or { buckets: [...] } (both shapes an
// operator plausibly exports). options: { production?: boolean }
function auditStorageConfig(input, options = {}) {
  const production = options.production === true;
  const problems = [];
  const add = (level, code, name, message) =>
    problems.push(problem(level, code, name, message));

  let buckets = null;
  if (Array.isArray(input)) buckets = input;
  else if (input && typeof input === "object" &&
           Array.isArray(input.buckets)) buckets = input.buckets;
  if (buckets === null) {
    add("fail", "buckets-not-a-list", null,
      "bucket export is not a JSON array (or {\"buckets\": [...]}) of " +
      "bucket rows; nothing was audited");
    return finish(problems, production, 0);
  }
  if (buckets.length > MAX_BUCKETS) {
    add("fail", "too-many-buckets", null,
      `bucket export has ${buckets.length} rows (max ${MAX_BUCKETS}); ` +
      "audit in batches — refusing to silently check only some");
    return finish(problems, production, buckets.length);
  }
  if (buckets.length === 0) {
    add("warn", "no-buckets", null,
      "bucket export is empty; storage is unused or the export is " +
      "from the wrong instance — an empty audit is not a pass");
    return finish(problems, production, 0);
  }

  const seen = new Map(); // lowercase id -> first exact id
  buckets.forEach((bucket, index) => {
    const label = bucket && typeof bucket === "object" &&
      typeof bucket.id === "string" && bucket.id
      ? clean(bucket.id) : `bucket[${index}]`;
    if (!bucket || typeof bucket !== "object" || Array.isArray(bucket)) {
      add("fail", "bucket-not-an-object", label,
        "bucket row is not a JSON object; it cannot be audited and " +
        "must not be trusted as private");
      return;
    }

    // --- identity ---
    const id = bucket.id;
    if (!validBucketId(id)) {
      add("fail", "bucket-id-invalid", label,
        "bucket id is missing or not a valid bucket name " +
        "([a-zA-Z0-9][a-zA-Z0-9._-]{0,62}, no \"..\"); the gateway " +
        "refuses such buckets, so this export does not match a " +
        "running instance");
    } else {
      if (RESERVED_BUCKETS.has(id.toLowerCase())) {
        add("fail", "bucket-id-reserved", label,
          `bucket id "${clean(id)}" collides with a reserved ` +
          "/storage/v1 route name; objects in it are shadowed by " +
          "the route and unreachable by their public URL");
      }
      const lower = id.toLowerCase();
      if (seen.has(lower)) {
        const first = seen.get(lower);
        add("fail", "bucket-id-duplicate", label,
          first === id
            ? `duplicate bucket id "${clean(id)}"; the export is ` +
              "ambiguous about which row's policy applies"
            : `bucket ids "${clean(first)}" and "${clean(id)}" ` +
              "differ only by case; they collide on case-insensitive " +
              "filesystems and in operator tooling");
      } else seen.set(lower, id);
    }
    if (bucket.name !== undefined && typeof bucket.name !== "string") {
      add("fail", "bucket-name-invalid", label,
        "bucket name is not a string; the export shape does not " +
        "match storage.buckets");
    }

    // --- public flag: the whole read policy ---
    let isPublic = false;
    if (bucket.public === undefined) {
      add("warn", "bucket-public-missing", label,
        "public flag is absent; the database default is private, " +
        "but an export without it cannot prove the bucket is not " +
        "public — re-export with the flag");
    } else if (typeof bucket.public !== "boolean") {
      // bucketJson coerces with !!, so the string "false" would
      // read back as public:true. Never guess at this field.
      add("fail", "bucket-public-not-boolean", label,
        "public flag is not a JSON boolean; truthiness coercion " +
        "would turn a string like \"false\" into public — fix the " +
        "export, do not interpret it");
    } else isPublic = bucket.public;

    if (isPublic && typeof id === "string") {
      if (id.toLowerCase() === "private") {
        add("fail", "private-bucket-public", label,
          "the seeded \"private\" bucket is public: every object in " +
          "it is readable with no auth at " +
          "/storage/v1/object/public/private/…");
      } else if (SENSITIVE_NAME.test(id)) {
        add("warn", "sensitive-bucket-public", label,
          `bucket "${clean(id)}" is public but its name reads as ` +
          "non-public; confirm every object in it is meant to be " +
          "world-readable");
      }
    }
    if (!isPublic && typeof id === "string" &&
        id.toLowerCase() === "public") {
      add("warn", "public-bucket-private", label,
        "the seeded \"public\" bucket is private; legacy public " +
        "URLs into it will 404 — intended, or a flipped flag?");
    }

    // --- owner (value never printed) ---
    if (bucket.owner !== undefined && bucket.owner !== null &&
        typeof bucket.owner !== "string") {
      add("fail", "bucket-owner-invalid", label,
        "bucket owner is neither a string nor null; the export " +
        "shape does not match storage.buckets");
    }

    // --- size limit ---
    const limit = bucket.file_size_limit;
    if (limit === undefined || limit === null) {
      if (isPublic) {
        add(production ? "fail" : "warn", "public-bucket-no-size-limit",
          label,
          "public bucket has no file_size_limit; uploads are bounded " +
          "only by the 50MB hard cap, so anyone who can upload can " +
          "fill disk 50MB at a time into a world-readable bucket" +
          (production ? " — set a limit in production" : ""));
      }
    } else if (typeof limit !== "number" || !Number.isInteger(limit) ||
               limit <= 0) {
      add("fail", "bucket-size-limit-invalid", label,
        "file_size_limit is not a positive integer number of bytes; " +
        "a non-numeric limit compares as NaN at upload time and " +
        "the size check silently never trips");
    } else if (limit > BODY_LIMIT) {
      add("warn", "bucket-size-limit-ineffective", label,
        `file_size_limit ${limit} exceeds the 50MB hard cap; the ` +
        "effective limit is 50MB no matter what this row says");
    }

    // --- mime allowlist ---
    const allowed = bucket.allowed_mime_types;
    if (allowed === undefined || allowed === null ||
        (Array.isArray(allowed) && allowed.length === 0)) {
      if (isPublic) {
        add(production ? "fail" : "warn", "public-bucket-any-mime",
          label,
          "public bucket has no allowed_mime_types; upload mime is " +
          "caller-supplied and public objects are served inline " +
          "with that Content-Type and no CSP/nosniff guard, so an " +
          "uploaded text/html or image/svg+xml object is stored " +
          "XSS on the gateway origin" +
          (production ? " — set an allowlist in production" : ""));
      }
    } else if (!Array.isArray(allowed)) {
      add("fail", "bucket-mime-not-a-list", label,
        "allowed_mime_types is not a JSON array or null; the export " +
        "shape does not match storage.buckets");
    } else {
      for (const entry of allowed) {
        const kind = mimeEntryKind(entry);
        const shown = typeof entry === "string" ? clean(entry) : "(non-string)";
        if (kind === "invalid") {
          add("fail", "bucket-mime-entry-invalid", label,
            `allowed_mime_types entry "${shown}" is not ` +
            "\"type/subtype\" or \"type/*\"; it can never match an " +
            "upload, so it protects nothing while looking like it does");
        } else if (kind === "wildcard") {
          add(isPublic ? "fail" : "warn", "bucket-mime-wildcard", label,
            "\"*/*\" in allowed_mime_types allows every mime type" +
            (isPublic
              ? ", including text/html served inline from the " +
                "gateway origin (stored XSS)"
              : "; harmless while private, a stored-XSS hole the " +
                "moment this bucket is made public"));
        } else if (isPublic && kind === "exact" &&
                   SCRIPTABLE_MIME.has(entry.toLowerCase())) {
          add("fail", "public-bucket-scriptable-mime", label,
            `public bucket allows "${shown}"; public objects are ` +
            "served inline with the stored Content-Type and no " +
            "CSP/nosniff guard, so this is stored XSS on the " +
            "gateway origin for anyone who can upload");
        } else if (isPublic && kind === "type-wildcard" &&
                   (entry.toLowerCase() === "text/*" ||
                    entry.toLowerCase() === "image/*")) {
          add("warn", "public-bucket-broad-mime", label,
            `public bucket allows "${shown}", which includes ` +
            (entry.toLowerCase() === "text/*"
              ? "text/html" : "image/svg+xml") +
            " — active content served inline from the gateway " +
            "origin; enumerate exact types instead");
        }
      }
    }
  });

  return finish(problems, production, buckets.length);
}

function finish(problems, production, bucketCount) {
  const summary = {
    fail: problems.filter((p) => p.level === "fail").length,
    warn: problems.filter((p) => p.level === "warn").length,
  };
  return {
    ok: summary.fail === 0,
    production,
    buckets: bucketCount,
    problems: problems.slice(0, MAX_PROBLEMS),
    truncated: problems.length > MAX_PROBLEMS,
    summary,
  };
}

function formatReport(result) {
  const lines = [
    `FrancoBase storage audit: ${result.ok ? "PASS" : "FAIL"} - ` +
      `${result.summary.fail} fail, ${result.summary.warn} warn, ` +
      `${result.buckets} bucket(s)` +
      (result.production ? " (production)" : ""),
  ];
  for (const p of result.problems) {
    lines.push(
      `  ${p.level.toUpperCase()} [${p.code}] ` +
        `${p.name ? `${p.name}: ` : ""}${p.message}`);
  }
  if (result.truncated) {
    lines.push(`  … problem list truncated at ${MAX_PROBLEMS}`);
  }
  return lines.join("\n");
}

module.exports = {
  auditStorageConfig, formatReport, BODY_LIMIT, RESERVED_BUCKETS,
  SCRIPTABLE_MIME, MAX_PROBLEMS, MAX_BUCKETS,
};
