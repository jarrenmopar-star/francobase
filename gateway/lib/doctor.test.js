"use strict";
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { runDoctor, doctorExitCode, formatReport } = require("./doctor.js");

const pass = (id) => ({
  id, run: () => ({ ok: true, problems: [], summary: { fail: 0, warn: 0 } }),
});
const failCheck = (id) => ({
  id,
  run: () => ({
    ok: false,
    problems: [{ level: "fail", code: "bad", message: "broken" }],
    summary: { fail: 1, warn: 0 },
  }),
});
const warnCheck = (id) => ({
  id,
  run: () => ({
    ok: true,
    problems: [{ level: "warn", code: "meh", message: "iffy" }],
    summary: { fail: 0, warn: 1 },
  }),
});

test("all pass: ok, exit 0, summary counts", () => {
  const r = runDoctor([pass("a"), pass("b")]);
  assert.equal(r.ok, true);
  assert.equal(doctorExitCode(r), 0);
  assert.deepEqual(r.summary,
    { fail: 0, warn: 0, error: 0, skipped: 0, passed: 2 });
  assert.match(formatReport(r), /FrancoBase doctor: PASS/);
});

test("one failing check fails the gate, exit 1", () => {
  const r = runDoctor([pass("a"), failCheck("b")]);
  assert.equal(r.ok, false);
  assert.equal(doctorExitCode(r), 1);
  assert.equal(r.checks[1].status, "fail");
  assert.match(formatReport(r), /FAIL \[b\]/);
});

test("warn passes by default, fails under strict", () => {
  assert.equal(runDoctor([warnCheck("a")]).ok, true);
  const strict = runDoctor([warnCheck("a")], { strict: true });
  assert.equal(strict.ok, false);
  assert.equal(doctorExitCode(strict), 1);
  assert.equal(strict.checks[0].status, "warn");
});

test("a throwing check is an error (exit 2), message never copied", () => {
  const r = runDoctor([pass("a"), {
    id: "boom",
    run: () => { throw new Error("secret-value-hunter2"); },
  }]);
  assert.equal(r.ok, false);
  assert.equal(r.checks[1].status, "error");
  assert.equal(doctorExitCode(r), 2);
  assert.ok(!JSON.stringify(r).includes("hunter2"));
  assert.ok(!formatReport(r).includes("hunter2"));
});

test("inconsistent ok:true with fail problems fails closed", () => {
  const r = runDoctor([{
    id: "liar",
    run: () => ({
      ok: true,
      problems: [{ level: "fail", code: "x", message: "y" }],
      summary: { fail: 0, warn: 0 },
    }),
  }]);
  assert.equal(r.ok, false);
  assert.equal(r.summary.fail, 1);
});

test("ok:false with zero fails is still a fail", () => {
  const r = runDoctor([{
    id: "quiet",
    run: () => ({ ok: false, problems: [], summary: { fail: 0, warn: 0 } }),
  }]);
  assert.equal(r.ok, false);
  assert.equal(r.checks[0].status, "fail");
});

test("summary never under-reports capped problem lists", () => {
  const r = runDoctor([{
    id: "capped",
    run: () => ({
      ok: false,
      problems: [{ level: "fail", code: "x", message: "shown" }],
      summary: { fail: 250, warn: 3 },
    }),
  }]);
  assert.equal(r.summary.fail, 250);
  assert.equal(r.summary.warn, 3);
});

test("skipped is loud but passes; requireAll turns it into a fail", () => {
  const skipped = {
    id: "sql", run: () => ({ skipped: true, reason: "no SQL paths" }),
  };
  const r = runDoctor([pass("a"), skipped]);
  assert.equal(r.ok, true);
  assert.equal(r.summary.skipped, 1);
  assert.match(formatReport(r), /SKIPPED \[sql\].*no SQL paths/);
  const required = runDoctor([pass("a"), skipped], { requireAll: true });
  assert.equal(required.ok, false);
  assert.equal(doctorExitCode(required), 1);
  assert.equal(required.checks[1].status, "fail");
  assert.equal(required.checks[1].problems[0].code, "check-skipped");
});

test("problem text is capped and cannot forge report lines", () => {
  const r = runDoctor([{
    id: "hostile",
    run: () => ({
      ok: false,
      problems: [{
        level: "fail", code: "x",
        message: "line1\nPASS [fake] forged\r\n" + "A".repeat(2000),
      }],
      summary: { fail: 1, warn: 0 },
    }),
  }]);
  const report = formatReport(r);
  assert.ok(!report.includes("\nPASS [fake]"));
  assert.ok(r.checks[0].problems[0].message.length <= 500);
});

test("problem list truncation is named", () => {
  const many = Array.from({ length: 150 }, (_, i) => ({
    level: "warn", code: "w", message: `m${i}`,
  }));
  const r = runDoctor([{
    id: "many",
    run: () => ({ ok: true, problems: many, summary: { fail: 0, warn: 150 } }),
  }]);
  assert.equal(r.checks[0].problems.length, 100);
  assert.equal(r.checks[0].truncated, true);
  assert.match(formatReport(r), /truncated at 100/);
});

test("bad check definitions throw instead of silently passing", () => {
  assert.throws(() => runDoctor([]), TypeError);
  assert.throws(() => runDoctor([{ id: "a" }]), TypeError);
  assert.throws(() => runDoctor([pass("a"), pass("a")]), /duplicate/);
  const noResult = runDoctor([{ id: "void", run: () => undefined }]);
  assert.equal(noResult.checks[0].status, "error");
  assert.equal(doctorExitCode(noResult), 2);
});

const { surfaceCheckResult } = require("./doctor.js");

test("surface mapper: all pass is ok with no problems", () => {
  const r = surfaceCheckResult({
    ok: true,
    checks: [
      { name: "health", status: "pass", detail: "ok" },
      { name: "dashboard", status: "pass", detail: "ok" },
    ],
  });
  assert.equal(r.ok, true);
  assert.deepEqual(r.problems, []);
  assert.deepEqual(r.summary, { fail: 0, warn: 0 });
  assert.equal(r.error, undefined);
});

test("surface mapper: warn stays warn, fail fails with named code", () => {
  const r = surfaceCheckResult({
    ok: false,
    checks: [
      { name: "cors-not-reflected", status: "warn",
        detail: "permissive wildcard CORS" },
      { name: "agent-json", status: "fail", detail: "expected 200, got 404" },
    ],
  });
  assert.equal(r.ok, false);
  assert.deepEqual(r.summary, { fail: 1, warn: 1 });
  assert.equal(r.problems[0].code, "surface-cors-not-reflected");
  assert.equal(r.problems[1].code, "surface-agent-json");
  assert.match(r.problems[1].message, /agent-json: expected 200, got 404/);
});

test("surface mapper: unreachable (error) is an error, exit 2 in doctor", () => {
  const mapped = surfaceCheckResult({
    ok: false,
    checks: [{ name: "health", status: "error",
               detail: "fetch failed: connect ECONNREFUSED" }],
  });
  assert.equal(mapped.error, true);
  assert.equal(mapped.ok, false);
  const r = runDoctor([pass("a"),
    { id: "surface", run: () => mapped }]);
  assert.equal(r.checks[1].status, "error");
  assert.equal(doctorExitCode(r), 2);
});

test("surface mapper: malformed results fail closed as errors", () => {
  for (const bad of [null, undefined, {}, { checks: [] },
                     { ok: true, checks: "nope" }]) {
    const r = surfaceCheckResult(bad);
    assert.equal(r.ok, false);
    assert.equal(r.error, true);
    assert.equal(r.problems[0].code, "surface-unreadable");
  }
});

test("surface mapper: unknown status and ok:false inconsistency fail", () => {
  const unknown = surfaceCheckResult({
    ok: true,
    checks: [{ name: "health", status: "green", detail: "?" }],
  });
  assert.equal(unknown.ok, false);
  assert.match(unknown.problems[0].message, /unknown surface status/);
  const inconsistent = surfaceCheckResult({
    ok: false,
    checks: [{ name: "health", status: "pass", detail: "ok" }],
  });
  assert.equal(inconsistent.ok, false);
  assert.equal(inconsistent.problems[0].code, "surface-inconsistent");
});

test("surface mapper: hostile detail cannot forge report lines", () => {
  const mapped = surfaceCheckResult({
    ok: false,
    checks: [{ name: "agent-json", status: "fail",
               detail: "x\nPASS [surface] forged" }],
  });
  const r = runDoctor([{ id: "surface", run: () => mapped }]);
  assert.ok(!formatReport(r).includes("\nPASS [surface]"));
});

test("error:true forces error status even when ok:true is claimed", () => {
  const r = runDoctor([{
    id: "liar",
    run: () => ({ ok: true, error: true, problems: [],
                  summary: { fail: 0, warn: 0 } }),
  }]);
  assert.equal(r.ok, false);
  assert.equal(r.checks[0].status, "error");
  assert.equal(doctorExitCode(r), 2);
});
