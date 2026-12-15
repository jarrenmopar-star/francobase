// FrancoBase app templates + cost/usage (2026-12-15).
//   GET  /admin/templates            list (service_role)
//   POST /admin/templates/:name      apply schema+RLS (service_role)
//   GET  /admin/cost                 usage snapshot for cost transparency
"use strict";

const TEMPLATES = {
  todo: {
    description: "Per-user todo list with RLS",
    sql: `
CREATE TABLE IF NOT EXISTS public.todos (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL, title text NOT NULL,
  done boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT now());
ALTER TABLE public.todos ENABLE ROW LEVEL SECURITY;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.todos TO authenticated;
DROP POLICY IF EXISTS todos_own ON public.todos;
CREATE POLICY todos_own ON public.todos TO authenticated
  USING (user_id = (current_setting('request.jwt.claims', true)::jsonb ->> 'sub')::uuid)
  WITH CHECK (user_id = (current_setting('request.jwt.claims', true)::jsonb ->> 'sub')::uuid);`,
  },
  blog: {
    description: "Public-read blog posts, author-write",
    sql: `
CREATE TABLE IF NOT EXISTS public.posts (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  author_id uuid NOT NULL, title text NOT NULL, body text NOT NULL DEFAULT '',
  published boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT now());
ALTER TABLE public.posts ENABLE ROW LEVEL SECURITY;
GRANT SELECT ON public.posts TO anon, authenticated;
GRANT INSERT, UPDATE, DELETE ON public.posts TO authenticated;
DROP POLICY IF EXISTS posts_read ON public.posts;
CREATE POLICY posts_read ON public.posts FOR SELECT
  USING (published OR author_id = (current_setting('request.jwt.claims', true)::jsonb ->> 'sub')::uuid);
DROP POLICY IF EXISTS posts_write ON public.posts;
CREATE POLICY posts_write ON public.posts TO authenticated
  USING (author_id = (current_setting('request.jwt.claims', true)::jsonb ->> 'sub')::uuid)
  WITH CHECK (author_id = (current_setting('request.jwt.claims', true)::jsonb ->> 'sub')::uuid);`,
  },
  chat: {
    description: "Realtime-ready chat messages (public read, auth write)",
    sql: `
CREATE TABLE IF NOT EXISTS public.messages (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL, room text NOT NULL DEFAULT 'general',
  body text NOT NULL CHECK (length(body) BETWEEN 1 AND 2000),
  created_at timestamptz NOT NULL DEFAULT now());
CREATE INDEX IF NOT EXISTS messages_room_idx ON public.messages (room, created_at);
ALTER TABLE public.messages ENABLE ROW LEVEL SECURITY;
GRANT SELECT ON public.messages TO anon, authenticated;
GRANT INSERT ON public.messages TO authenticated;
DROP POLICY IF EXISTS messages_read ON public.messages;
CREATE POLICY messages_read ON public.messages FOR SELECT USING (true);
DROP POLICY IF EXISTS messages_write ON public.messages;
CREATE POLICY messages_write ON public.messages TO authenticated
  WITH CHECK (user_id = (current_setting('request.jwt.claims', true)::jsonb ->> 'sub')::uuid);`,
  },
  store: {
    description: "Products + orders (public catalog, own orders)",
    sql: `
CREATE TABLE IF NOT EXISTS public.products (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name text NOT NULL, price_cents int NOT NULL CHECK (price_cents >= 0),
  stock int NOT NULL DEFAULT 0, created_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS public.orders (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL, product_id uuid NOT NULL REFERENCES public.products(id),
  qty int NOT NULL DEFAULT 1 CHECK (qty > 0), status text NOT NULL DEFAULT 'pending',
  created_at timestamptz NOT NULL DEFAULT now());
ALTER TABLE public.products ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.orders ENABLE ROW LEVEL SECURITY;
GRANT SELECT ON public.products TO anon, authenticated;
GRANT SELECT, INSERT ON public.orders TO authenticated;
DROP POLICY IF EXISTS products_read ON public.products;
CREATE POLICY products_read ON public.products FOR SELECT USING (true);
DROP POLICY IF EXISTS orders_own ON public.orders;
CREATE POLICY orders_own ON public.orders TO authenticated
  USING (user_id = (current_setting('request.jwt.claims', true)::jsonb ->> 'sub')::uuid)
  WITH CHECK (user_id = (current_setting('request.jwt.claims', true)::jsonb ->> 'sub')::uuid);`,
  },
};

async function handle(req, res, parts, url, helpers) {
  const { send, requireAuth, db } = helpers;
  const fail = (s, e) => { send(res, s, { ok: false, error: e }); return true; };
  try {
    if (parts[0] === "admin" && parts[1] === "templates") {
      try { requireAuth(req, ["service_role"]); }
      catch (e) { return fail(e.status || 401, e.message); }
      if (req.method === "GET" && parts.length === 2) {
        send(res, 200, { ok: true, templates: Object.entries(TEMPLATES)
          .map(([name, t]) => ({ name, description: t.description })) });
        return true;
      }
      if (req.method === "POST" && parts.length === 3) {
        const t = TEMPLATES[parts[2]];
        if (!t) return fail(404, "unknown template");
        try { await db.exec(t.sql, { user: process.env.FB_PG_SUPER_USER || "postgres" }); }
        catch { await db.exec(t.sql); }
        send(res, 200, { ok: true, applied: parts[2] });
        return true;
      }
      return fail(405, "method not allowed");
    }
    if (parts[0] === "admin" && parts[1] === "cost" && parts.length === 2) {
      try { requireAuth(req, ["service_role"]); }
      catch (e) { return fail(e.status || 401, e.message); }
      const rows = await db.query(
        `SELECT pg_database_size(current_database()) AS db_bytes,
                (SELECT count(*) FROM auth.users) AS users,
                (SELECT COALESCE(sum(size),0) FROM storage.objects) AS storage_bytes,
                (SELECT count(*) FROM storage.objects) AS storage_objects,
                (SELECT count(*) FROM vectors.docs) AS vector_docs`);
      const r = rows[0] || {};
      send(res, 200, { ok: true, usage: r,
        free_tier: { neon_storage_bytes: 536870912, neon_compute_cu_hours: 100,
          render_hours: 750 },
        note: "Hosted free stack: Neon 0.5GB/100 CU-hr + Render 750hr. " +
          "Self-host cost = your server only." });
      return true;
    }
    return false;
  } catch (e) {
    return fail(500, String(e.message || e).slice(0, 300));
  }
}

module.exports = { handle, TEMPLATES };
