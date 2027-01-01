"use strict";
// Migration safety auditor: statically audits migration SQL BEFORE it runs,
// so a destructive or lock-heavy statement fails in CI instead of during a
// deploy. Companion to rls-audit.js (who can see the data) — this one is
// about not destroying or freezing it: DROP TABLE/COLUMN, TRUNCATE,
// unbounded DELETE/UPDATE, NOT NULL without a default, non-concurrent index
// builds, constraints added without NOT VALID, renames that break deployed
// clients. Pure functions, no I/O, zero dependencies.
//
// Parsing contract: same masking as rls-audit.js (comments, strings, and
// dollar-quoted bodies never count as DDL; an unterminated literal fails
// closed). Tables plainly CREATEd earlier in the same audited set are known
// empty/new, so index builds, NOT NULL columns, constraints, and even a
// later DROP of that same new table are not flagged — CREATE TABLE IF NOT
// EXISTS earns no such exemption (the table may pre-exist with data).
// Dynamic SQL (EXECUTE format(...)) is invisible to a lexical audit; the
// docs say so plainly.
//
// Waivers: a finding can be waived only explicitly, per statement, with a
// reason, e.g. directly above the statement:
//   -- migration-audit: allow drop-column contract phase, clients updated
// A waiver without a reason, or naming an unknown rule, does not apply and
// warns itself. Waived findings are counted and listed, never hidden.

const { maskSql, splitStatements, MAX_PROBLEMS } = require("./rls-audit.js");

const RULES = {
  "drop-table": "fail",
  "drop-column": "fail",
  "drop-schema": "fail",
  "drop-database": "fail",
  "truncate": "fail",
  "delete-unbounded": "fail",
  "update-unbounded": "fail",
  "add-column-not-null": "fail",
  "alter-column-type": "warn",
  "set-not-null": "warn",
  "create-index-nonconcurrent": "warn",
  "drop-index-nonconcurrent": "warn",
  "add-constraint-validated": "warn",
  "rename": "warn",
  "vacuum-full": "warn",
  "reindex-nonconcurrent": "warn",
};

const IDENT = String.raw`(?:\"((?:[^\"]|\"\")*)\"|([A-Za-z_][A-Za-z0-9_$]*))`;
const QUALIFIED = new RegExp(
  String.raw`^(?:only\s+)?${IDENT}(?:\s*\.\s*${IDENT})?`, "i");

function unquoteIdent(quoted, bare) {
  if (quoted !== undefined) return quoted.replace(/""/g, '"');
  return bare.toLowerCase();
}

// Parse a possibly schema-qualified name at the start of `rest`.
// Returns { key, display, length } or null. Unqualified names key under
// "public" (search_path is unknowable statically; docs say so).
function parseName(rest) {
  const m = QUALIFIED.exec(rest);
  if (!m) return null;
  const first = unquoteIdent(m[1], m[2]);
  if (m[3] !== undefined || m[4] !== undefined) {
    const name = unquoteIdent(m[3], m[4]);
    return { key: `${first}.${name}`, display: `${first}.${name}`,
             length: m[0].length };
  }
  return { key: `public.${first}`, display: first, length: m[0].length };
}

// Split on commas at paren depth 0 (ALTER TABLE multi-action lists).
function splitTopLevel(text) {
  const parts = [];
  let depth = 0;
  let start = 0;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === "(") depth++;
    else if (c === ")") depth = Math.max(0, depth - 1);
    else if (c === "," && depth === 0) {
      parts.push(text.slice(start, i));
      start = i + 1;
    }
  }
  parts.push(text.slice(start));
  return parts.map((p) => p.trim()).filter(Boolean);
}

// Top-level WHERE clause text of a DELETE/UPDATE, or null. A WHERE nested
// in a subquery does not bound the outer statement, so depth matters.
function topLevelWhere(text) {
  let depth = 0;
  const re = /\(|\)|\bwhere\b/gi;
  let m;
  while ((m = re.exec(text)) !== null) {
    if (m[0] === "(") depth++;
    else if (m[0] === ")") depth = Math.max(0, depth - 1);
    else if (depth === 0) return text.slice(m.index + m[0].length);
  }
  return null;
}

function isAlwaysTrueExpr(expr) {
  let e = expr.trim().toLowerCase().replace(/\s+/g, "");
  // Trailing clauses do not bound anything either.
  e = e.replace(/(returning|using|from)\b.*$/, "");
  while (e.startsWith("(") && e.endsWith(")")) e = e.slice(1, -1);
  return ["true", "true::boolean", "true::bool", "1=1"].includes(e);
}

// Waiver comments in the ORIGINAL text: line -> [{ code, reason }].
// Only whole-line `-- migration-audit: allow ...` comments count, so a
// waiver inside a string or trailing code can never smuggle itself in.
function parseWaivers(text) {
  const byLine = new Map();
  const lines = text.split("\n");
  for (let i = 0; i < lines.length; i++) {
    const m = /^\s*--\s*migration-audit:\s*allow\s+([a-z][a-z0-9-]*)\b[ \t]*(.*)$/
      .exec(lines[i]);
    if (m) {
      const list = byLine.get(i + 1) || [];
      list.push({ code: m[1], reason: m[2].trim() });
      byLine.set(i + 1, list);
    }
  }
  return byLine;
}

// Audit SQL files in apply order: [{ name, text }, ...].
// Returns { ok, problems, waived, summary, files }.
function auditMigrations(files) {
  const problems = [];
  const waived = [];
  const createdHere = new Set(); // plain CREATE TABLE in this set: known new
  const tempHere = new Set();

  const push = (level, code, where, message) => {
    if (problems.length < MAX_PROBLEMS) {
      problems.push({ level, code, name: where, message: `${where}: ${message}` });
    }
  };

  for (const file of files) {
    const { masked, unterminated } = maskSql(file.text);
    const waivers = parseWaivers(file.text);
    const usedWaiverLines = new Set();
    if (unterminated !== null) {
      push("fail", "unterminated-literal", `${file.name}:${unterminated}`,
        "unterminated string/comment/dollar-quote; the rest of this file " +
        "cannot be audited and the migration would fail or misparse");
    }

    for (const stmt of splitStatements(masked)) {
      const where = `${file.name}:${stmt.line}`;
      const findings = []; // { code, message } for this statement
      const add = (code, message) => findings.push({ code, message });
      const s = stmt.text;
      let m;

      if ((m = /^create\s+(temp|temporary|unlogged)?\s*table\s+(if\s+not\s+exists\s+)?/i.exec(s))) {
        const name = parseName(s.slice(m[0].length));
        if (name && !m[2]) {
          if (m[1] && /temp/i.test(m[1])) tempHere.add(name.key);
          else createdHere.add(name.key);
        }
      } else if ((m = /^drop\s+table\s+(?:if\s+exists\s+)?/i.exec(s))) {
        for (const part of splitTopLevel(s.slice(m[0].length))) {
          const name = parseName(part.replace(/\s+(cascade|restrict)\s*$/i, ""));
          if (!name) continue;
          if (tempHere.has(name.key) || createdHere.has(name.key)) continue;
          add("drop-table",
            `DROP TABLE ${name.display} destroys its data; if this is the ` +
            "contract phase of an expand/contract migration, waive it with a reason");
        }
      } else if (/^drop\s+schema\b/i.test(s)) {
        add("drop-schema", "DROP SCHEMA destroys everything in it");
      } else if (/^drop\s+database\b/i.test(s)) {
        add("drop-database", "DROP DATABASE in a migration");
      } else if ((m = /^drop\s+index\s+(concurrently\s+)?/i.exec(s))) {
        if (!m[1]) {
          add("drop-index-nonconcurrent",
            "DROP INDEX without CONCURRENTLY takes a lock that blocks writes; " +
            "use DROP INDEX CONCURRENTLY (outside a transaction)");
        }
      } else if ((m = /^truncate\s+(?:table\s+)?/i.exec(s))) {
        const name = parseName(s.slice(m[0].length));
        if (!name || !(tempHere.has(name.key) || createdHere.has(name.key))) {
          add("truncate",
            `TRUNCATE ${name ? name.display : ""} empties the table; ` +
            "waive with a reason if the table is a disposable staging table");
        }
      } else if (/^delete\s+from\b/i.test(s)) {
        const whereClause = topLevelWhere(s);
        if (whereClause === null || isAlwaysTrueExpr(whereClause)) {
          add("delete-unbounded",
            "DELETE without a bounding WHERE empties the table row by row");
        }
      } else if (/^update\b/i.test(s)) {
        const whereClause = topLevelWhere(s);
        if (whereClause === null || isAlwaysTrueExpr(whereClause)) {
          add("update-unbounded",
            "UPDATE without a bounding WHERE rewrites every row");
        }
      } else if ((m = /^create\s+(unique\s+)?index\s+(concurrently\s+)?/i.exec(s))) {
        if (!m[2]) {
          const on = /\bon\s+/i.exec(s.slice(m[0].length));
          const name = on ? parseName(s.slice(m[0].length + on.index + on[0].length)) : null;
          if (!name || !createdHere.has(name.key)) {
            add("create-index-nonconcurrent",
              `CREATE INDEX on ${name ? name.display : "an existing table"} ` +
              "without CONCURRENTLY blocks writes for the whole build; use " +
              "CREATE INDEX CONCURRENTLY (outside a transaction)");
          }
        }
      } else if (/^vacuum\s+full\b/i.test(s)) {
        add("vacuum-full",
          "VACUUM FULL rewrites the table under an exclusive lock");
      } else if ((m = /^reindex\s+(concurrently\s+)?/i.exec(s))) {
        if (!m[1]) {
          add("reindex-nonconcurrent",
            "REINDEX without CONCURRENTLY blocks writes; use REINDEX CONCURRENTLY");
        }
      } else if ((m = /^alter\s+table\s+(?:if\s+exists\s+)?/i.exec(s))) {
        const name = parseName(s.slice(m[0].length));
        const rest = name ? s.slice(m[0].length + name.length) : "";
        const isNew = name !== null &&
          (createdHere.has(name.key) || tempHere.has(name.key));
        const display = name ? name.display : "table";
        for (const action of splitTopLevel(rest)) {
          let a;
          if ((a = /^drop\s+column\s+(?:if\s+exists\s+)?/i.exec(action))) {
            const col = parseName(action.slice(a[0].length));
            if (!isNew) {
              add("drop-column",
                `DROP COLUMN ${col ? col.display : ""} on ${display} destroys ` +
                "its data and breaks any deployed client still selecting it");
            }
          } else if (/^add\s+column\b/i.test(action)) {
            if (!isNew && /\bnot\s+null\b/i.test(action) &&
                !/\bdefault\b/i.test(action) &&
                !/\bgenerated\b/i.test(action)) {
              add("add-column-not-null",
                `ADD COLUMN ... NOT NULL on ${display} without a DEFAULT ` +
                "fails on a non-empty table; add it nullable (or with a " +
                "default), backfill, then SET NOT NULL");
            }
          } else if (/^alter\s+column\b/i.test(action) &&
                     /\b(set\s+data\s+)?type\b/i.test(action)) {
            if (!isNew) {
              add("alter-column-type",
                `ALTER COLUMN TYPE on ${display} can rewrite the table under ` +
                "lock and fail on unconvertible values; prefer a new column " +
                "+ backfill + swap");
            }
          } else if (/^alter\s+column\b/i.test(action) &&
                     /\bset\s+not\s+null\b/i.test(action)) {
            if (!isNew) {
              add("set-not-null",
                `SET NOT NULL on ${display} scans the table under lock unless ` +
                "a validated CHECK constraint already proves it");
            }
          } else if (/^add\s+(constraint\s+\S+\s+)?(foreign\s+key|check)\b/i.test(action)) {
            if (!isNew && !/\bnot\s+valid\b/i.test(action)) {
              add("add-constraint-validated",
                `ADD constraint on ${display} validates existing rows under ` +
                "lock; add it NOT VALID, then VALIDATE CONSTRAINT separately");
            }
          } else if (/^add\s+(constraint\s+\S+\s+)?(primary\s+key|unique)\b/i.test(action)) {
            if (!isNew && !/\busing\s+index\b/i.test(action)) {
              add("add-constraint-validated",
                `ADD PRIMARY KEY/UNIQUE on ${display} builds an index under ` +
                "lock; build it CONCURRENTLY first, then ADD ... USING INDEX");
            }
          } else if (/^rename\s+(to|column)\b/i.test(action)) {
            if (!isNew) {
              add("rename",
                `RENAME on ${display} breaks deployed clients using the old ` +
                "name; expand/contract instead");
            }
          }
        }
        // A rename moves the known-new tracking with the table.
        const renameTo = /\brename\s+to\s+/i.exec(rest);
        if (name && renameTo && createdHere.has(name.key)) {
          const target = parseName(rest.slice(renameTo.index + renameTo[0].length));
          if (target) {
            createdHere.delete(name.key);
            // RENAME TO takes a bare name in the table's own schema.
            const schema = name.key.slice(0, name.key.lastIndexOf("."));
            createdHere.add(`${schema}.${target.display.split(".").pop()}`);
          }
        }
      }

      // Apply waivers from the line(s) directly above the statement.
      const applicable = [];
      for (let ln = stmt.line - 1; ln >= 1 && waivers.has(ln); ln--) {
        applicable.push(...waivers.get(ln).map((w) => ({ ...w, line: ln })));
        usedWaiverLines.add(ln);
      }
      for (const w of applicable) {
        if (!(w.code in RULES)) {
          push("warn", "unknown-waiver", `${file.name}:${w.line}`,
            `waiver names unknown rule "${w.code}"; it waives nothing`);
        } else if (!w.reason) {
          push("warn", "waiver-no-reason", `${file.name}:${w.line}`,
            `waiver for ${w.code} has no reason and does not apply; ` +
            "state why this is safe");
        }
      }
      for (const f of findings) {
        const waiver = applicable.find(
          (w) => w.code === f.code && w.reason && w.code in RULES);
        if (waiver) {
          waived.push({ code: f.code, name: where, reason: waiver.reason,
                        message: `${where}: ${f.message}` });
        } else {
          push(RULES[f.code], f.code, where, f.message);
        }
      }
    }

    // Waivers that never sat above a statement waive nothing; say so, or a
    // misplaced waiver reads as protection it does not provide.
    for (const [ln, list] of waivers) {
      if (!usedWaiverLines.has(ln)) {
        for (const w of list) {
          push("warn", "waiver-unused", `${file.name}:${ln}`,
            `waiver for ${w.code} is not directly above a statement and ` +
            "waives nothing");
        }
      }
    }
  }

  const summary = {
    fail: problems.filter((p) => p.level === "fail").length,
    warn: problems.filter((p) => p.level === "warn").length,
    waived: waived.length,
  };
  return { ok: summary.fail === 0, problems, waived, summary,
           files: files.length };
}

function auditMigrationSql(text) {
  return auditMigrations([{ name: "<sql>", text }]);
}

function formatReport(result) {
  const lines = [];
  for (const p of result.problems) {
    lines.push(`${p.level.toUpperCase()} [${p.code}] ${p.message}`);
  }
  for (const w of result.waived) {
    lines.push(`WAIVED [${w.code}] ${w.name} — ${w.reason}`);
  }
  lines.push(
    `migration-audit: ${result.files} file(s), ${result.summary.fail} fail, ` +
    `${result.summary.warn} warn, ${result.summary.waived} waived — ` +
    (result.ok ? "PASS" : "FAIL"));
  return lines.join("\n");
}

module.exports = { auditMigrations, auditMigrationSql, formatReport, RULES };
