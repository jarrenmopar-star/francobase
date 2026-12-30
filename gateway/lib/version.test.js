"use strict";
// Version-drift guard (Dec 16, 2026 incident: /health reported 1.0.0
// while the repo shipped 1.6.0). Every user-visible version pin must
// equal package.json, in the unit suite — not only in CI.
const test = require("node:test");
const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");

const root = join(__dirname, "../..");
const read = (rel) => readFileSync(join(root, rel), "utf8");

test("all version pins match package.json", () => {
  const version = JSON.parse(read("package.json")).version;
  assert.match(version, /^\d+\.\d+\.\d+$/, "package.json version is semver");
  const esc = version.replace(/\./g, "\\.");

  const pins = [
    ["config.json", JSON.parse(read("config.json")).version],
    ["bin/francobase.mjs installer pin",
      (read("bin/francobase.mjs").match(/--branch["',\s]+v(\d+\.\d+\.\d+)/) || [])[1]],
    ["gateway/server.js fallback",
      (read("gateway/server.js").match(/CONFIG\.version \|\| "(\d+\.\d+\.\d+)"/) || [])[1]],
    ["gateway/lib/ai.js serverInfo",
      (read("gateway/lib/ai.js").match(/serverInfo: \{ name: "francobase", version: "(\d+\.\d+\.\d+)"/) || [])[1]],
    ["bin/mcp-stdio.mjs serverInfo",
      (read("bin/mcp-stdio.mjs").match(/serverInfo: \{ name: "francobase", version: "(\d+\.\d+\.\d+)"/) || [])[1]],
    ["agent.json mit-v entry",
      (read("agent.json").match(/mit-v(\d+\.\d+\.\d+)/) || [])[1]],
    ["SECURITY.md current release",
      (read("SECURITY.md").match(/\(currently v(\d+\.\d+\.\d+)\)/) || [])[1]],
  ];
  for (const [where, found] of pins)
    assert.strictEqual(found, version, `${where} drifted: ${found} != ${version}`);

  assert.match(read("CHANGELOG.md"), new RegExp(`^## v${esc} `, "m"),
    "CHANGELOG.md has a heading for the current version");
  assert.ok(read("README.md").includes(`v${version}`),
    "README.md mentions the current version");
});
