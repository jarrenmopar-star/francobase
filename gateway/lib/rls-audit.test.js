"use strict";
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { auditSql, auditSqlFiles, isAlwaysTrue } = require("./rls-audit.js");

const codes = (r) => r.problems.map((p) => `${p.level}:${p.code}`);

test("table without RLS fails; enabling it passes", () => {
  const bad = auditSql("create table public.posts (id int);");
  assert.equal(bad.ok, false);
  assert.deepEqual(codes(bad), ["fail:rls-disabled"]);
  const good = auditSql(
    "create table public.posts (id int);" +
    "alter table public.posts enable row level security;");
  assert.equal(good.ok, true);
  assert.deepEqual(good.problems, []);
});

test("explicit DISABLE after ENABLE fails as disabled", () => {
  const r = auditSql(
    "create table t (id int); alter table t enable row level security;" +
    "alter table t disable row level security;");
  assert.deepEqual(codes(r), ["fail:rls-disabled"]);
  assert.match(r.problems[0].message, /explicitly DISABLED/);
});

test("USING (true) permissive policy fails", () => {
  const r = auditSql(
    "create table t (id int); alter table t enable row level security;" +
    "create policy p on t for select to authenticated using (true);");
  assert.deepEqual(codes(r), ["fail:permissive-policy"]);
});

test("missing USING defaults to true and fails (implicit)", () => {
  const r = auditSql(
    "create table t (id int); alter table t enable row level security;" +
    "create policy p on t for select to authenticated;");
  assert.deepEqual(codes(r), ["fail:permissive-implicit"]);
});

test("INSERT with no WITH CHECK fails implicit; WITH CHECK (true) fails", () => {
  const base = "create table t (id int); alter table t enable row level security;";
  assert.deepEqual(codes(auditSql(base +
    "create policy p on t for insert to authenticated;")),
    ["fail:permissive-implicit"]);
  assert.deepEqual(codes(auditSql(base +
    "create policy p on t for insert to authenticated with check (true);")),
    ["fail:permissive-policy"]);
  assert.deepEqual(codes(auditSql(base +
    "create policy p on t for insert to authenticated with check (auth.uid() = id);")),
    []);
});

test("owner-scoped policy passes clean", () => {
  const r = auditSql(
    "create table t (id int, owner uuid);" +
    "alter table t enable row level security;" +
    "create policy p on t for all to authenticated" +
    " using (auth.uid() = owner) with check (auth.uid() = owner);");
  assert.deepEqual(r.problems, []);
});

test("restrictive USING (true) is not flagged (it only narrows)", () => {
  const r = auditSql(
    "create table t (id int); alter table t enable row level security;" +
    "create policy p on t as restrictive for select to authenticated using (true);");
  assert.deepEqual(r.problems, []);
});

test("anon/public write policy warns; default TO is PUBLIC", () => {
  const base = "create table t (id int); alter table t enable row level security;";
  assert.deepEqual(codes(auditSql(base +
    "create policy p on t for update to anon using (id > 0) with check (id > 0);")),
    ["warn:anon-write-policy"]);
  assert.deepEqual(codes(auditSql(base +
    "create policy p on t for delete using (id > 0);")),
    ["warn:anon-write-policy"]);
  // anon SELECT with a real expression is the public-content pattern: clean.
  assert.deepEqual(codes(auditSql(base +
    "create policy p on t for select to anon using (id > 0);")), []);
});

test("DDL inside comments, strings, and function bodies never counts", () => {
  const r = auditSql([
    "-- create table public.fake1 (id int);",
    "/* create table public.fake2 (id int); */",
    "insert into seed values ('create table public.fake3 (id int);');",
    "create function f() returns void language plpgsql as $$",
    "begin execute 'create table public.fake4 (id int)'; end $$;",
    "create table public.real (id int);",
    "alter table public.real enable row level security;",
  ].join("\n"));
  assert.deepEqual(r.problems, []);
  assert.deepEqual(r.tables.map((t) => t.name), ["real"]);
});

test("unterminated literal fails closed", () => {
  const r = auditSql("create table t (id int);\ninsert into t values ('oops);");
  assert.equal(r.ok, false);
  assert.deepEqual(codes(r), ["fail:unparseable"]);
});

test("policy on a table never created/enabled in files warns unknown", () => {
  const r = auditSql(
    "create policy p on public.ghost for select to authenticated using (id > 0);");
  assert.deepEqual(codes(r), ["warn:policy-unknown-table"]);
});

test("non-public schemas are ignored unless requested", () => {
  const sql = "create table private.notes (id int);";
  assert.deepEqual(auditSql(sql).problems, []);
  assert.deepEqual(codes(auditSql(sql, { schemas: ["public", "private"] })),
    ["fail:rls-disabled"]);
});

test("quoted identifiers keep case; unqualified means public", () => {
  const r = auditSql('create table "MyPosts" (id int);');
  assert.deepEqual(codes(r), ["fail:rls-disabled"]);
  assert.equal(r.tables[0].name, "MyPosts");
  assert.equal(r.tables[0].schema, "public");
});

test("temp tables skipped; CREATE TABLE AS counted; DROP removes", () => {
  assert.deepEqual(auditSql("create temp table t (id int);").problems, []);
  assert.deepEqual(codes(auditSql("create table t as select 1 as id;")),
    ["fail:rls-disabled"]);
  assert.deepEqual(auditSql(
    "create table t (id int); drop table t;").problems, []);
});

test("rename keeps RLS state under the new name", () => {
  const r = auditSql(
    "create table old (id int); alter table old enable row level security;" +
    "alter table old rename to new;");
  assert.deepEqual(r.problems, []);
  assert.deepEqual(r.tables.map((t) => t.name), ["new"]);
});

test("views: plain warns, security_invoker passes, matview warns", () => {
  assert.deepEqual(codes(auditSql("create view public.v as select 1;")),
    ["warn:view-bypasses-rls"]);
  assert.deepEqual(auditSql(
    "create view public.v with (security_invoker = true) as select 1;").problems,
    []);
  assert.deepEqual(codes(auditSql(
    "create materialized view public.m as select 1;")),
    ["warn:materialized-view-no-rls"]);
});

test("SECURITY DEFINER needs a pinned, non-public search_path", () => {
  const fn = (tail) =>
    `create function public.f() returns int language sql security definer ${tail} as $$ select 1 $$;`;
  assert.deepEqual(codes(auditSql(fn(""))),
    ["warn:security-definer-search-path"]);
  assert.deepEqual(auditSql(fn("set search_path = ''")).problems, []);
  assert.deepEqual(codes(auditSql(fn("set search_path = public"))),
    ["warn:security-definer-search-path"]);
  // SECURITY INVOKER (the default) is not flagged.
  assert.deepEqual(auditSql(
    "create function public.g() returns int language sql as $$ select 1 $$;")
    .problems, []);
});

test("write grant to anon warns; select grant does not", () => {
  const base = "create table t (id int); alter table t enable row level security;";
  assert.deepEqual(codes(auditSql(base + "grant all on t to anon;")),
    ["warn:anon-write-grant"]);
  assert.deepEqual(auditSql(base + "grant select on t to anon;").problems, []);
  assert.deepEqual(auditSql(base + "grant all on t to authenticated;").problems, []);
});

test("files apply in order: enable in a later file satisfies create", () => {
  const r = auditSqlFiles([
    { name: "001.sql", text: "create table t (id int);" },
    { name: "002.sql", text: "alter table t enable row level security;" },
  ]);
  assert.deepEqual(r.problems, []);
  assert.equal(r.files, 2);
});

test("requireForce warns on enabled-but-not-forced tables", () => {
  const sql = "create table t (id int); alter table t enable row level security;";
  assert.deepEqual(auditSql(sql).problems, []);
  assert.deepEqual(codes(auditSql(sql, { requireForce: true })),
    ["warn:rls-not-forced"]);
  assert.deepEqual(auditSql(sql +
    "alter table t force row level security;", { requireForce: true }).problems,
    []);
});

test("isAlwaysTrue only matches exact always-true forms", () => {
  for (const e of ["true", "(true)", "(( true ))", "true::boolean", "1=1", "1 <> 0"])
    assert.equal(isAlwaysTrue(e), true, e);
  for (const e of ["auth.uid() = id", "true and id > 0", "not false", "id is not null"])
    assert.equal(isAlwaysTrue(e), false, e);
});

test("findings name file and line", () => {
  const r = auditSqlFiles([{ name: "m.sql",
    text: "\n\ncreate policy p on t for select using (true);" }]);
  assert.match(r.problems[0].message, /^m\.sql:3:/);
});
