// FrancoBase GraphQL (2026-12-15) — POST /graphql/v1
// pg_graphql-style relay over public tables with full RLS (queryAs):
//   query { notesCollection(first: 10, filter: {title: {ilike: "%dog%"}})
//           { edges { node { id title } } } }
//   query { notes(first: 10) { id title } }            (direct list)
//   mutation { insertIntoNotesCollection(objects: [{title: "x"}])
//              { records { id } } }
//   mutation { updateNotesCollection(set: {title: "y"},
//              filter: {id: {eq: 1}}) { records { id } } }
//   mutation { deleteFromNotesCollection(filter: {id: {eq: 1}})
//              { records { id } } }
// Filters: eq neq gt gte lt lte like ilike in is. Variables supported.
// Auth: anon/authenticated/service_role JWT; RLS decides visibility.
"use strict";

const IDENT_RE = /^[a-zA-Z_][a-zA-Z0-9_]*$/;
const OPS = { eq: "=", neq: "<>", gt: ">", gte: ">=", lt: "<", lte: "<=",
  like: "LIKE", ilike: "ILIKE" };

function tokenize(src) {
  const toks = [];
  let i = 0;
  while (i < src.length) {
    const c = src[i];
    if (/\s|,/.test(c)) { i++; continue; }
    if (c === "#") { while (i < src.length && src[i] !== "\n") i++; continue; }
    if ("{}()[]:$!".includes(c)) { toks.push(c); i++; continue; }
    if (src.startsWith("...", i)) { toks.push("..."); i += 3; continue; }
    if (c === '"') {
      if (src.startsWith('"""', i)) {
        const end = src.indexOf('"""', i + 3);
        if (end === -1) throw new Error("unterminated block string");
        toks.push({ str: src.slice(i + 3, end) }); i = end + 3; continue;
      }
      let j = i + 1, out = "";
      while (j < src.length && src[j] !== '"') {
        if (src[j] === "\\") { out += JSON.parse('"' + src.slice(j, j + 2) + '"'); j += 2; }
        else out += src[j++];
      }
      if (j >= src.length) throw new Error("unterminated string");
      toks.push({ str: out }); i = j + 1; continue;
    }
    const m = /^-?\d+(\.\d+)?([eE][+-]?\d+)?/.exec(src.slice(i));
    if (m && /[0-9-]/.test(c)) { toks.push({ num: parseFloat(m[0]) }); i += m[0].length; continue; }
    const n = /^[A-Za-z_][A-Za-z0-9_]*/.exec(src.slice(i));
    if (n) { toks.push({ name: n[0] }); i += n[0].length; continue; }
    throw new Error("unexpected character: " + c);
  }
  return toks;
}

function parse(src) {
  const toks = tokenize(src);
  let pos = 0;
  const peek = () => toks[pos], next = () => toks[pos++];
  const expect = (t) => { if (next() !== t) throw new Error("expected " + t); };
  function value(vars, depth = 0) {
    if (depth > 32) throw new Error("query nested too deeply");
    const t = next();
    if (t === "$") return vars[next().name];
    if (t === "[") { const arr = []; while (peek() !== "]") arr.push(value(vars, depth + 1)); expect("]"); return arr; }
    if (t === "{") {
      const obj = {};
      while (peek() !== "}") { const k = next().name; expect(":"); obj[k] = value(vars, depth + 1); }
      expect("}"); return obj;
    }
    if (t && t.str !== undefined) return t.str;
    if (t && t.num !== undefined) return t.num;
    if (t && t.name !== undefined) {
      if (t.name === "true") return true;
      if (t.name === "false") return false;
      if (t.name === "null") return null;
      return t.name; // enum
    }
    throw new Error("bad value");
  }
  function selectionSet(vars, depth = 0) {
    if (depth > 32) throw new Error("query nested too deeply");
    expect("{");
    const fields = [];
    while (peek() !== "}") {
      if (peek() === "...") throw new Error("fragments not supported");
      let name = next().name, alias = null;
      if (peek() === ":") { next(); alias = name; name = next().name; }
      const args = {};
      if (peek() === "(") {
        next();
        while (peek() !== ")") { const k = next().name; expect(":"); args[k] = value(vars); }
        expect(")");
      }
      let children = null;
      if (peek() === "{") children = selectionSet(vars, depth + 1);
      fields.push({ name, alias, args, children });
    }
    expect("}");
    return fields;
  }
  return (vars) => {
    let op = "query";
    if (peek() && peek().name && ["query", "mutation"].includes(peek().name)) op = next().name;
    if (peek() && peek().name) next(); // operation name
    if (peek() === "(") { // variable definitions: skip balanced
      let depth = 0;
      do { const t = next(); if (t === "(") depth++; if (t === ")") depth--; } while (depth > 0);
    }
    return { op, fields: selectionSet(vars || {}) };
  };
}

function camelToSnake(s) {
  return s.replace(/([a-z0-9])([A-Z])/g, "$1_$2").toLowerCase();
}
function tableOf(field) {
  let t = field.replace(/Collection$/, "");
  t = t.replace(/^(insertInto|update|deleteFrom)/, "");
  t = t.charAt(0).toLowerCase() + t.slice(1);
  return camelToSnake(t);
}
function whereClause(db, filter) {
  if (!filter || typeof filter !== "object") return "";
  const parts = [];
  for (const [col, cond] of Object.entries(filter)) {
    if (!IDENT_RE.test(col)) throw new Error("bad filter column");
    if (!cond || typeof cond !== "object") { parts.push(`"${col}" = ${db.lit(String(cond))}`); continue; }
    for (const [op, v] of Object.entries(cond)) {
      if (op === "in") {
        if (!Array.isArray(v) || !v.length) throw new Error("in needs non-empty list");
        parts.push(`"${col}" IN (${v.map((x) => db.lit(String(x))).join(",")})`);
      } else if (op === "is") {
        parts.push(`"${col}" IS ${v === null ? "NULL" : v ? "TRUE" : "FALSE"}`);
      } else if (OPS[op]) {
        parts.push(`"${col}" ${OPS[op]} ${db.lit(String(v))}`);
      } else throw new Error("unsupported filter op: " + op);
    }
  }
  return parts.length ? " WHERE " + parts.join(" AND ") : "";
}
function columnsOf(field) {
  // direct scalar children, or edges{node{...}}, or records{...}
  let kids = field.children || [];
  const wrap = kids.find((k) => ["edges", "records"].includes(k.name));
  if (wrap) {
    kids = wrap.children || [];
    const node = kids.find((k) => k.name === "node");
    if (node) kids = node.children || [];
  }
  const cols = kids.filter((k) => !k.children).map((k) => k.name);
  for (const c of cols) if (!IDENT_RE.test(c)) throw new Error("bad column: " + c);
  return cols.length ? cols : ["id"];
}
function shape(field, rows) {
  const kids = field.children || [];
  if (kids.some((k) => k.name === "edges"))
    return { edges: rows.map((node) => ({ node })) };
  if (kids.some((k) => k.name === "records")) return { records: rows };
  return rows;
}

async function execute(db, claims, doc) {
  const data = {};
  for (const field of doc.fields) {
    const key = field.alias || field.name;
    const table = tableOf(field.name);
    if (!IDENT_RE.test(table)) throw new Error("bad table: " + table);
    const cols = columnsOf(field).map((c) => '"' + c + '"').join(", ");
    let sql;
    if (doc.op === "query") {
      const first = Math.min(Math.max(parseInt(field.args.first, 10) || 100, 1), 1000);
      const offset = Math.max(parseInt(field.args.offset, 10) || 0, 0);
      const order = field.args.orderBy && IDENT_RE.test(String(field.args.orderBy))
        ? ` ORDER BY "${field.args.orderBy}"` : "";
      sql = `SELECT ${cols} FROM public."${table}"` +
        whereClause(db, field.args.filter) + order + ` LIMIT ${first} OFFSET ${offset}`;
    } else if (field.name.startsWith("insertInto")) {
      const objects = Array.isArray(field.args.objects) ? field.args.objects : [field.args.objects];
      if (!objects.length || objects.some((o) => !o || typeof o !== "object"))
        throw new Error("objects required");
      const keys = Object.keys(objects[0]);
      for (const k of keys) if (!IDENT_RE.test(k)) throw new Error("bad column: " + k);
      const values = objects.map((o) =>
        "(" + keys.map((k) => o[k] === null ? "NULL" : db.lit(String(o[k]))).join(",") + ")").join(",");
      sql = `INSERT INTO public."${table}" (${keys.map((k) => '"' + k + '"').join(",")}) ` +
        `VALUES ${values} RETURNING ${cols}`;
    } else if (field.name.startsWith("update")) {
      const set = field.args.set;
      if (!set || typeof set !== "object") throw new Error("set required");
      const assigns = Object.entries(set).map(([k, v]) => {
        if (!IDENT_RE.test(k)) throw new Error("bad column: " + k);
        return `"${k}" = ${v === null ? "NULL" : db.lit(String(v))}`;
      }).join(", ");
      sql = `UPDATE public."${table}" SET ${assigns}` +
        whereClause(db, field.args.filter) + ` RETURNING ${cols}`;
    } else if (field.name.startsWith("deleteFrom")) {
      sql = `DELETE FROM public."${table}"` +
        whereClause(db, field.args.filter) + ` RETURNING ${cols}`;
    } else throw new Error("unsupported mutation: " + field.name);
    const rows = await db.queryAs(claims.role, claims, sql);
    data[key] = shape(field, rows);
  }
  return data;
}

async function handle(req, res, parts, url, helpers) {
  if (!(parts[0] === "graphql" && parts[1] === "v1" && parts.length === 2)) return false;
  const { send, readJson, requireAuth, db } = helpers;
  if (req.method !== "POST") { send(res, 405, { errors: [{ message: "method not allowed" }] }); return true; }
  let claims;
  try { claims = requireAuth(req, ["anon", "authenticated", "service_role"]); }
  catch (e) { send(res, e.status || 401, { errors: [{ message: e.message }] }); return true; }
  let body;
  try { body = await readJson(req); } catch { body = null; }
  if (!body || typeof body.query !== "string") {
    send(res, 400, { errors: [{ message: "query (string) required" }] }); return true;
  }
  try {
    const doc = parse(body.query)(body.variables || {});
    const data = await execute(db, claims, doc);
    send(res, 200, { data });
  } catch (e) {
    send(res, 200, { errors: [{ message: String(e.message || e).slice(0, 300) }] });
  }
  return true;
}

module.exports = { handle, parse, tableOf };
