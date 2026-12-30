"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");

const root = join(__dirname, "../..");

test("published package includes the MCP stdio bridge", () => {
  const pkg = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
  assert.ok(pkg.files.includes("bin/mcp-stdio.mjs"));
  assert.ok(pkg.files.includes("llms.txt"));
});

test("MCP stdio source advertises the documented read-only tools and version", () => {
  const source = readFileSync(join(root, "bin/mcp-stdio.mjs"), "utf8");
  for (const name of ["health", "vector_search", "list_tables", "table_rows"])
    assert.match(source, new RegExp(`name: "${name}"`));
  const pkg = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
  const versionRe = pkg.version.replace(/\./g, "\\.");
  assert.match(source, new RegExp(`version: "${versionRe}"`));
  assert.match(source, /approximate row counts/);
  assert.doesNotMatch(source, /name: "(?:insert|update|delete|execute|sql)"/);
  const httpMcp = readFileSync(join(root, "gateway/lib/ai.js"), "utf8");
  assert.match(httpMcp, new RegExp(`serverInfo: \\{ name: "francobase", version: "${versionRe}" \\}`));
  assert.match(httpMcp, /name: "list_tables", description: "List public tables with approximate row counts"/);
});
