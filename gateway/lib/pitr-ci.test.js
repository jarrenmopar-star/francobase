"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { existsSync, readFileSync } = require("node:fs");
const { join } = require("node:path");

const root = join(__dirname, "../..");
const workflowPath = join(root, ".github/workflows/pitr-drill.yml");
const ciPath = join(root, ".github/workflows/ci.yml");

function read(file) {
  return readFileSync(file, "utf8");
}

function section(yaml, key) {
  const lines = yaml.split(/\r?\n/);
  const keyRe = new RegExp(`^(\\s*)${key}:\\s*(?:#[^\\n]*)?$`);
  let start = -1;
  let indent = 0;
  for (let i = 0; i < lines.length; i++) {
    const m = lines[i].match(keyRe);
    if (m) {
      start = i;
      indent = m[1].length;
      break;
    }
  }
  if (start === -1) return "";
  const out = [];
  for (let i = start + 1; i < lines.length; i++) {
    const line = lines[i];
    if (line.trim() === "") {
      out.push(line);
      continue;
    }
    if (line.match(/^\s*/)[0].length <= indent) break;
    out.push(line);
  }
  return out.join("\n");
}

function runBlockAt(lines, start) {
  const m = lines[start].match(/^(\s*)run:\s*(.*?)\s*$/);
  if (!m) return null;
  const indent = m[1].length;
  const inline = m[2].trim();
  if (/^[|>][-+]?$/.test(inline)) {
    const collected = [];
    let j = start + 1;
    while (j < lines.length) {
      const line = lines[j];
      if (line.trim() === "") {
        collected.push("");
        j++;
        continue;
      }
      if (line.match(/^\s*/)[0].length <= indent) break;
      collected.push(line.slice(indent));
      j++;
    }
    return { block: collected.join("\n"), next: j };
  }
  return { block: inline, next: start + 1 };
}

function runBlocks(yaml) {
  const lines = yaml.split(/\r?\n/);
  const blocks = [];
  let i = 0;
  while (i < lines.length) {
    if (!/^\s*run:\s*/.test(lines[i])) {
      i++;
      continue;
    }
    const { block, next } = runBlockAt(lines, i);
    blocks.push(block);
    i = next;
  }
  return blocks;
}

function unitTestBlocks(ci) {
  const lines = ci.split(/\r?\n/);
  const named = lines
    .map((line, i) => ({ line, i }))
    .filter(({ line }) => /^\s*-\s*name:/.test(line));
  const pick =
    named.find(({ line }) => /unit\s*test/i.test(line)) ||
    named.find(({ line }) => /unit/i.test(line));
  if (pick) {
    const runIdx = lines.findIndex(
      (line, i) => i > pick.i && /^\s*run:\s*/.test(line)
    );
    if (runIdx !== -1) {
      const { block } = runBlockAt(lines, runIdx);
      if (block) return [block];
    }
  }
  return runBlocks(ci);
}

function assertMatchesAny(value, regexes, message) {
  assert.ok(
    regexes.some((re) => re.test(value)),
    message
  );
}

function assertFullSuiteGlob(block) {
  assert.match(
    block,
    /node\s+--test[^\n]*gateway\/lib\/\*\.test\.js/,
    "unit-test step must run the full suite glob: node --test gateway/lib/*.test.js"
  );
  const explicit = block.match(/gateway\/lib\/(?!\*)[^\s|;]*\.test\.js/g) || [];
  assert.equal(
    explicit.length,
    0,
    `unit-test step must not enumerate individual test files: ${explicit.join(", ")}`
  );
}

test("pitr-drill workflow exists and is non-empty", () => {
  assert.ok(existsSync(workflowPath), `${workflowPath} must exist`);
  assert.ok(read(workflowPath).trim().length > 0, "workflow must not be empty");
});

test("pitr-drill workflow declares the required triggers and path filters", () => {
  const wf = read(workflowPath);
  assert.match(wf, /name:\s*["']?PITR drill["']?/);

  const push = section(wf, "push");
  const pullRequest = section(wf, "pull_request");
  assert.ok(push.length > 0, "workflow must define a push trigger");
  assert.ok(
    pullRequest.length > 0,
    "workflow must define a pull_request trigger"
  );

  for (const [label, body] of [
    ["push", push],
    ["pull_request", pullRequest],
  ]) {
    assertMatchesAny(
      body,
      [
        /branches:\s*\[[^\]]*\bmain\b/m,
        /^\s*-\s*main\s*$/m,
      ],
      `${label} must target main`
    );
    for (const pattern of [
      "bin/pitr-*.sh",
      "tests/test-pitr*.sh",
      ".github/workflows/pitr-drill.yml",
    ]) {
      assert.ok(
        body.includes(pattern),
        `${label} paths must include ${pattern}`
      );
    }
  }

  const schedule = section(wf, "schedule");
  assert.ok(schedule.length > 0, "workflow must define a schedule trigger");
  assert.match(
    schedule,
    /cron:\s*['"]?37 14 \* \* 1['"]?/,
    "schedule cron must be 37 14 * * 1"
  );
  assert.ok(
    wf.includes("workflow_dispatch"),
    "workflow must support workflow_dispatch"
  );
});

test("pitr-drill workflow is read-only, secret-free, and concurrency-safe", () => {
  const wf = read(workflowPath);

  const permissions = section(wf, "permissions");
  assert.ok(permissions.length > 0, "workflow must declare top-level permissions");
  assert.match(permissions, /contents:\s*read/);
  assert.doesNotMatch(permissions, /contents:\s*write/);
  assert.doesNotMatch(wf, /secrets\./);

  const concurrency = section(wf, "concurrency");
  assert.ok(concurrency.length > 0, "workflow must declare concurrency");
  assert.match(concurrency, /github\.ref/);
  assert.match(concurrency, /cancel-in-progress:\s*true/);

  const expressions = [...wf.matchAll(/\$\{\{\s*([^}]*?)\s*\}\}/g)].map((m) =>
    m[1].trim()
  );
  assert.ok(expressions.length > 0, "workflow must key concurrency by github.ref");
  for (const expression of expressions) {
    assert.equal(
      expression,
      "github.ref",
      "unexpected workflow expression: " + expression
    );
  }
});

test("pitr-drill workflow installs Postgres, runs all PITR checks, and verifies PASS", () => {
  const wf = read(workflowPath);

  assert.ok(wf.includes("actions/checkout@v5"));
  assert.ok(wf.includes("sudo apt-get update"));
  assert.ok(
    wf.includes("sudo apt-get install -y postgresql"),
    "workflow must install postgresql server+client"
  );

  assert.ok(
    wf.includes("sh tests/test-pitr.sh"),
    "workflow must run sh tests/test-pitr.sh"
  );
  assert.ok(
    wf.includes("sh tests/test-pitr-drill.sh"),
    "workflow must run sh tests/test-pitr-drill.sh"
  );
  assert.ok(
    wf.includes("sh bin/pitr-drill.sh"),
    "workflow must run the live drill"
  );
  assert.ok(
    wf.includes("tee pitr-drill.log"),
    "live drill output must be captured to pitr-drill.log"
  );

  assert.match(
    wf,
    /grep\s+-Fq\s+'pitr-drill:\s*PASS'/,
    "a step must verify the log contains pitr-drill: PASS"
  );
  assert.ok(
    wf.includes("$GITHUB_STEP_SUMMARY"),
    "PASS line must be appended to GITHUB_STEP_SUMMARY"
  );

  assert.match(wf, /runs-on:\s*ubuntu-latest/);
  assert.match(wf, /timeout-minutes:\s*15/);
  assert.match(wf, /^\s*pitr-drill:\s*$/m);
});

test("ci.yml unit-test step runs the full gateway/lib suite via glob", () => {
  const ci = read(ciPath);
  const blocks = unitTestBlocks(ci);
  assert.ok(blocks.length > 0, "ci.yml must contain a unit-test run block");
  const full = blocks.find((block) =>
    /node\s+--test[^\n]*gateway\/lib\/\*\.test\.js/.test(block)
  );
  assert.ok(
    full,
    "ci.yml unit-test step must run node --test gateway/lib/*.test.js (full suite glob)"
  );
  assertFullSuiteGlob(full);
});

test("archive_command invokes the WAL archiver via sh (exec-bit independent)", () => {
  const drill = read(join(root, "bin/pitr-drill.sh"));
  assert.match(
    drill,
    /archive_command = '[^']*sh "\$BIN\/pitr-archive-wal\.sh" %p %f'/,
    "drill archive_command must run pitr-archive-wal.sh via sh"
  );
  const docs = read(join(root, "docs/PITR.md"));
  assert.match(
    docs,
    /archive_command = '[^']*sh \/path\/to\/bin\/pitr-archive-wal\.sh %p %f'/,
    "docs archive_command example must run pitr-archive-wal.sh via sh"
  );
});
