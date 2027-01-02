"use strict";
// FrancoBase doctor: one gate over the standalone checks (preflight
// config, auth config audit, RLS policy audit, migration safety audit,
// and optionally the hosted surface check).
//
// Pure aggregation with injected runners: this module imports nothing and
// runs no check itself, so it can be unit-tested with fakes and wired to
// the real checks in bin/doctor.mjs.
//
// Fail-closed rules:
// - A check that throws is an ERROR, never a pass, and the overall result
//   is not ok. The thrown message is never copied into the report (it may
//   embed env values or file contents); only the check id is named.
// - A check reporting ok:true while carrying fail problems is a FAIL.
// - A check reporting ok:false with zero fails is still a FAIL.
// - A skipped check is listed loudly with its reason; with requireAll a
//   skip is a FAIL, so CI can demand every check actually ran.
// - Problem text is capped and control characters are stripped, so a
//   hostile migration filename/message cannot forge report lines.
// - A check may report error:true (it ran but could not reach what it
//   checks, e.g. the hosted surface is unreachable): that is an ERROR
//   (exit 2), never a pass, even if it also claims ok:true.

const MAX_PROBLEMS_PER_CHECK = 100;
const MAX_TEXT = 500;

function cleanText(value) {
  if (typeof value !== "string") return "";
  // Strip C0/C1 controls (incl. CR/LF) so one problem = one report line.
  const stripped = value.replace(/[\u0000-\u001f\u007f-\u009f]/g, " ");
  return stripped.length > MAX_TEXT
    ? stripped.slice(0, MAX_TEXT - 1) + "…"
    : stripped;
}

function nonNegInt(value) {
  return Number.isSafeInteger(value) && value >= 0 ? value : null;
}

function normalizeProblems(raw) {
  if (!Array.isArray(raw)) return { problems: [], truncated: false };
  const problems = [];
  for (const p of raw.slice(0, MAX_PROBLEMS_PER_CHECK)) {
    if (!p || typeof p !== "object") continue;
    const level = p.level === "fail" ? "fail" : "warn";
    problems.push({
      level,
      code: cleanText(p.code) || "unspecified",
      message: cleanText(p.message),
      ...(typeof p.name === "string" && p.name
        ? { name: cleanText(p.name) }
        : {}),
    });
  }
  return { problems, truncated: raw.length > MAX_PROBLEMS_PER_CHECK };
}

function runOne(check, requireAll) {
  const base = { id: check.id, title: check.title || check.id };
  let result;
  try {
    result = check.run();
  } catch {
    return {
      ...base,
      status: "error",
      ok: false,
      summary: { fail: 0, warn: 0 },
      problems: [{
        level: "fail",
        code: "check-error",
        message: `check "${check.id}" could not run; ` +
          "run it standalone for details",
      }],
      truncated: false,
    };
  }
  if (!result || typeof result !== "object") {
    return {
      ...base,
      status: "error",
      ok: false,
      summary: { fail: 0, warn: 0 },
      problems: [{
        level: "fail",
        code: "check-error",
        message: `check "${check.id}" returned no result`,
      }],
      truncated: false,
    };
  }
  if (result.skipped === true) {
    const reason = cleanText(result.reason) || "not configured";
    return {
      ...base,
      status: requireAll ? "fail" : "skipped",
      ok: !requireAll,
      reason,
      summary: { fail: requireAll ? 1 : 0, warn: 0 },
      problems: requireAll
        ? [{
            level: "fail",
            code: "check-skipped",
            message: `check "${check.id}" was skipped (${reason}) ` +
              "but --require-all demands it run",
          }]
        : [],
      truncated: false,
    };
  }
  const { problems, truncated } = normalizeProblems(result.problems);
  const derived = {
    fail: problems.filter((p) => p.level === "fail").length,
    warn: problems.filter((p) => p.level === "warn").length,
  };
  // Prefer the check's own summary (its problem list may be capped), but
  // never let it under-report what the problems themselves show.
  const reported = result.summary && typeof result.summary === "object"
    ? result.summary
    : {};
  const summary = {
    fail: Math.max(nonNegInt(reported.fail) ?? 0, derived.fail),
    warn: Math.max(nonNegInt(reported.warn) ?? 0, derived.warn),
  };
  const ok = result.ok === true && summary.fail === 0 &&
    result.error !== true;
  const status = result.error === true ? "error"
    : !ok ? "fail" : summary.warn > 0 ? "warn" : "pass";
  return { ...base, status, ok, summary, problems, truncated };
}

// checks: [{ id, title?, run: () => checkResult | { skipped, reason } }]
// options: { strict?: boolean, requireAll?: boolean }
function runDoctor(checks, options = {}) {
  if (!Array.isArray(checks) || checks.length === 0) {
    throw new TypeError("runDoctor needs at least one check");
  }
  const seen = new Set();
  for (const check of checks) {
    if (!check || typeof check.id !== "string" || !check.id ||
        typeof check.run !== "function") {
      throw new TypeError("each check needs an id and a run function");
    }
    if (seen.has(check.id)) {
      throw new TypeError(`duplicate check id: ${check.id}`);
    }
    seen.add(check.id);
  }
  const strict = options.strict === true;
  const requireAll = options.requireAll === true;
  const results = checks.map((check) => runOne(check, requireAll));
  const summary = {
    fail: results.reduce((n, r) => n + r.summary.fail, 0),
    warn: results.reduce((n, r) => n + r.summary.warn, 0),
    error: results.filter((r) => r.status === "error").length,
    skipped: results.filter((r) => r.status === "skipped").length,
    passed: results.filter((r) => r.status === "pass").length,
  };
  const ok = results.every((r) => r.ok) &&
    !(strict && summary.warn > 0);
  return { ok, strict, requireAll, checks: results, summary };
}

// 0 pass, 1 fail (or warn under --strict), 2 a check could not run.
function doctorExitCode(result) {
  if (result.summary.error > 0) return 2;
  return result.ok ? 0 : 1;
}

function formatReport(result) {
  const lines = [
    `FrancoBase doctor: ${result.ok ? "PASS" : "FAIL"}` +
      ` - ${result.summary.fail} fail, ${result.summary.warn} warn, ` +
      `${result.summary.error} error, ${result.summary.skipped} skipped`,
  ];
  for (const check of result.checks) {
    const label = check.status.toUpperCase();
    const counts = check.status === "skipped"
      ? check.reason
      : `${check.summary.fail} fail, ${check.summary.warn} warn`;
    lines.push(`${label} [${check.id}] ${check.title} - ${counts}`);
    for (const p of check.problems) {
      lines.push(
        `  ${p.level.toUpperCase()} [${p.code}] ` +
          `${p.name ? `${p.name}: ` : ""}${p.message}`);
    }
    if (check.truncated) {
      lines.push(
        `  … problem list truncated at ${MAX_PROBLEMS_PER_CHECK}; ` +
          "run the check standalone for the full list");
    }
  }
  return lines.join("\n");
}

// Map a bin/surface-check.mjs runChecks() result ({ ok, checks:
// [{ name, status: pass|warn|fail|error, detail }] }) into a doctor
// check result, so the hosted surface can join the same verdict as the
// offline checks. Fail-closed: a missing/empty/malformed result is an
// error, an unknown per-check status is a fail, surface "error" checks
// (unreachable) make the whole check an error, and ok:false with every
// sub-check passing is still a fail. Detail text is cleaned here and
// again by normalizeProblems, so a hostile hosted response cannot forge
// report lines.
function surfaceCheckResult(surface) {
  if (!surface || typeof surface !== "object" ||
      !Array.isArray(surface.checks) || surface.checks.length === 0) {
    return {
      ok: false,
      error: true,
      problems: [{
        level: "fail",
        code: "surface-unreadable",
        message: "hosted surface check returned no checks",
      }],
      summary: { fail: 1, warn: 0 },
    };
  }
  const problems = [];
  let errors = 0;
  for (const check of surface.checks) {
    const rawName = check && typeof check === "object" ? check.name : null;
    const name = cleanText(rawName) || "unknown";
    const code = "surface-" +
      (name.toLowerCase().replace(/[^a-z0-9-]+/g, "-")
        .replace(/^-+|-+$/g, "") || "unknown");
    const detail = cleanText(
      check && typeof check === "object" ? check.detail : null);
    const status = check && typeof check === "object" ? check.status : null;
    if (status === "pass") continue;
    if (status === "warn") {
      problems.push({ level: "warn", code,
        message: detail ? `${name}: ${detail}` : name });
    } else if (status === "fail" || status === "error") {
      if (status === "error") errors++;
      problems.push({ level: "fail", code,
        message: detail ? `${name}: ${detail}` : name });
    } else {
      problems.push({ level: "fail", code,
        message: `${name}: unknown surface status ` +
          JSON.stringify(cleanText(status) || null) });
    }
  }
  const fail = problems.filter((p) => p.level === "fail").length;
  if (surface.ok === false && fail === 0) {
    problems.push({
      level: "fail",
      code: "surface-inconsistent",
      message: "hosted surface check reported not-ok with no failing " +
        "sub-check; failing closed",
    });
  }
  const summary = {
    fail: problems.filter((p) => p.level === "fail").length,
    warn: problems.filter((p) => p.level === "warn").length,
  };
  return {
    ok: summary.fail === 0 && surface.ok !== false,
    ...(errors > 0 ? { error: true } : {}),
    problems,
    summary,
  };
}

module.exports = { runDoctor, doctorExitCode, formatReport,
                   surfaceCheckResult, MAX_PROBLEMS_PER_CHECK };
