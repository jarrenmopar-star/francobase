"use strict";
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { auditMigrationSql, auditMigrations } = require("./migration-audit.js");

const codes = (r) => r.problems.map((p) => `${p.level}:${p.code}`);

test("destructive DDL fails: drop table/column, truncate, drop schema", () => {
  assert.deepEqual(codes(auditMigrationSql("drop table public.posts;")),
    ["fail:drop-table"]);
  assert.deepEqual(codes(auditMigrationSql(
    "alter table public.posts drop column body;")), ["fail:drop-column"]);
  assert.deepEqual(codes(auditMigrationSql("truncate table public.posts;")),
    ["fail:truncate"]);
  assert.deepEqual(codes(auditMigrationSql("drop schema public cascade;")),
    ["fail:drop-schema"]);
  const multi = auditMigrationSql("drop table a, b cascade;");
  assert.deepEqual(codes(multi), ["fail:drop-table", "fail:drop-table"]);
});

test("unbounded DELETE/UPDATE fail; bounded pass; WHERE true is unbounded", () => {
  assert.deepEqual(codes(auditMigrationSql("delete from posts;")),
    ["fail:delete-unbounded"]);
  assert.deepEqual(codes(auditMigrationSql("update posts set x = 1;")),
    ["fail:update-unbounded"]);
  assert.deepEqual(codes(auditMigrationSql("delete from posts where true;")),
    ["fail:delete-unbounded"]);
  assert.deepEqual(auditMigrationSql(
    "delete from posts where id = 1; update posts set x = 1 where id = 2;"
  ).problems, []);
  // A WHERE inside a subquery does not bound the outer DELETE.
  assert.deepEqual(codes(auditMigrationSql(
    "delete from posts using (select id from t where x) s;")),
    ["fail:delete-unbounded"]);
});

test("ADD COLUMN NOT NULL needs a default on an existing table", () => {
  assert.deepEqual(codes(auditMigrationSql(
    "alter table posts add column slug text not null;")),
    ["fail:add-column-not-null"]);
  assert.deepEqual(auditMigrationSql(
    "alter table posts add column slug text not null default '';"
  ).problems, []);
  assert.deepEqual(auditMigrationSql(
    "alter table posts add column slug text;").problems, []);
});

test("lock-heavy operations warn; concurrent/NOT VALID forms pass", () => {
  assert.deepEqual(codes(auditMigrationSql(
    "create index idx on posts (slug);")),
    ["warn:create-index-nonconcurrent"]);
  assert.deepEqual(auditMigrationSql(
    "create index concurrently idx on posts (slug);").problems, []);
  assert.deepEqual(codes(auditMigrationSql("drop index idx;")),
    ["warn:drop-index-nonconcurrent"]);
  assert.deepEqual(codes(auditMigrationSql(
    "alter table posts add constraint fk foreign key (a) references t (id);")),
    ["warn:add-constraint-validated"]);
  assert.deepEqual(auditMigrationSql(
    "alter table posts add constraint fk foreign key (a) references t (id) not valid;"
  ).problems, []);
  assert.deepEqual(codes(auditMigrationSql(
    "alter table posts alter column slug type varchar(10);")),
    ["warn:alter-column-type"]);
  assert.deepEqual(codes(auditMigrationSql(
    "alter table posts alter column slug set not null;")),
    ["warn:set-not-null"]);
  assert.deepEqual(codes(auditMigrationSql(
    "alter table posts rename column slug to handle;")), ["warn:rename"]);
  assert.deepEqual(codes(auditMigrationSql("vacuum full posts;")),
    ["warn:vacuum-full"]);
  assert.deepEqual(codes(auditMigrationSql("reindex index idx;")),
    ["warn:reindex-nonconcurrent"]);
});

test("tables created in the same set are known-new and exempt", () => {
  const r = auditMigrationSql(
    "create table public.posts (id int);" +
    "create index idx on public.posts (id);" +
    "alter table public.posts add column slug text not null;" +
    "alter table public.posts drop column slug;");
  assert.deepEqual(r.problems, []);
  // CREATE TABLE IF NOT EXISTS may be a pre-existing table: no exemption.
  const r2 = auditMigrationSql(
    "create table if not exists public.posts (id int);" +
    "create index idx on public.posts (id);");
  assert.deepEqual(codes(r2), ["warn:create-index-nonconcurrent"]);
  // Temp tables can be truncated/dropped freely.
  assert.deepEqual(auditMigrationSql(
    "create temp table scratch (id int); truncate scratch; drop table scratch;"
  ).problems, []);
});

test("multi-action ALTER TABLE checks every action", () => {
  const r = auditMigrationSql(
    "alter table posts add column a int, drop column b, " +
    "add column c text not null;");
  assert.deepEqual(codes(r).sort(),
    ["fail:add-column-not-null", "fail:drop-column"]);
  // Commas inside parens do not split actions.
  assert.deepEqual(auditMigrationSql(
    "alter table posts add constraint ck check (a in (1, 2)) not valid;"
  ).problems, []);
});

test("waiver with a reason waives one statement and is listed", () => {
  const r = auditMigrationSql(
    "-- migration-audit: allow drop-column contract phase, clients updated\n" +
    "alter table posts drop column body;\n" +
    "alter table posts drop column title;");
  assert.deepEqual(codes(r), ["fail:drop-column"]);
  assert.equal(r.summary.waived, 1);
  assert.match(r.waived[0].reason, /contract phase/);
});

test("waiver without reason or with unknown rule does not apply", () => {
  const noReason = auditMigrationSql(
    "-- migration-audit: allow drop-table\n" + "drop table posts;");
  assert.deepEqual(codes(noReason).sort(),
    ["fail:drop-table", "warn:waiver-no-reason"]);
  const unknown = auditMigrationSql(
    "-- migration-audit: allow drop-tabel typo\n" + "drop table posts;");
  assert.deepEqual(codes(unknown).sort(),
    ["fail:drop-table", "warn:unknown-waiver"]);
  const misplaced = auditMigrationSql(
    "-- migration-audit: allow drop-table cleanup\n\n" + "drop table posts;");
  assert.deepEqual(codes(misplaced).sort(),
    ["fail:drop-table", "warn:waiver-unused"]);
});

test("DDL inside strings, comments, and function bodies never counts", () => {
  const r = auditMigrationSql(
    "-- drop table posts;\n" +
    "insert into notes (body) values ('drop table posts; truncate t;');\n" +
    "create function f() returns void language plpgsql as $$\n" +
    "begin delete from posts; end $$;");
  assert.deepEqual(r.problems, []);
});

test("unterminated literal fails closed; state tracks across files", () => {
  const bad = auditMigrationSql("insert into t values ('oops);");
  assert.deepEqual(codes(bad), ["fail:unterminated-literal"]);
  const across = auditMigrations([
    { name: "001.sql", text: "create table public.posts (id int);" },
    { name: "002.sql", text: "create index idx on public.posts (id);" },
  ]);
  assert.deepEqual(across.problems, []);
  assert.equal(across.files, 2);
});
