-- FrancoBase 017 — public demo tools schema (2026-12-13).
-- Five tools proving distinct FrancoBase features: Semantic Notes
-- (vectors), Live Poll (realtime+DB), File Drop (storage), Guestbook
-- (auth+RLS), JSON Bin (REST). Additive + idempotent: safe to run
-- twice, touches no existing tables. tools.* is not exposed via
-- PostgREST (db-schemas=public) — modules/tools is the gate, running
-- as francobase_app. uid pattern matches 004/014/016.
-- NOTE: deploy tree also carries 017_swarm.sql (unrelated); filenames
-- are distinct and start.sh references each explicitly.
CREATE SCHEMA IF NOT EXISTS tools;

CREATE TABLE IF NOT EXISTS tools.notes (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  text TEXT NOT NULL CHECK (char_length(text) BETWEEN 1 AND 2000),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS tools.polls (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  question TEXT NOT NULL CHECK (char_length(question) BETWEEN 1 AND 300),
  options JSONB NOT NULL,
  votes JSONB NOT NULL DEFAULT '[]'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS tools.drops (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  filename TEXT NOT NULL DEFAULT '',
  storage_path TEXT NOT NULL,
  size_bytes BIGINT NOT NULL DEFAULT 0,
  mime TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS tools.guestbook (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES auth.users (id) ON DELETE CASCADE,
  name TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 80),
  message TEXT NOT NULL CHECK (char_length(message) BETWEEN 1 AND 500),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS tools.bins (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  data JSONB NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS tools_notes_created_idx ON tools.notes (created_at DESC);
CREATE INDEX IF NOT EXISTS tools_guestbook_created_idx ON tools.guestbook (created_at DESC);

-- Private storage bucket for file drops (signed-URL downloads only).
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM information_schema.tables
             WHERE table_schema = 'storage' AND table_name = 'buckets') THEN
    INSERT INTO storage.buckets (id, name, public) VALUES ('drops', 'drops', false)
      ON CONFLICT (id) DO NOTHING;
  END IF;
END $$;

-- Seed 8 varied sample notes (fixed UUIDs, idempotent) + queue their
-- embeddings once (guard: skip if already embedded, since the vector
-- worker deletes pending rows after embedding and boot re-applies this).
INSERT INTO tools.notes (id, text) VALUES
  ('a1000000-0000-4000-8000-000000000001', 'The corgi sprinted across the wet grass chasing a tennis ball while the kids laughed from the porch.'),
  ('a1000000-0000-4000-8000-000000000002', 'Quarterly revenue grew after the subscription price test, but churn rose among small teams on the free plan.'),
  ('a1000000-0000-4000-8000-000000000003', 'Simmer the tomato sauce low for forty minutes with garlic, basil, and a pinch of sugar before tossing with pasta.'),
  ('a1000000-0000-4000-8000-000000000004', 'Postgres row-level security policies check the JWT claims on every query, so tenants only ever see their own rows.'),
  ('a1000000-0000-4000-8000-000000000005', 'We hiked the ridge trail at sunrise, crossed two creeks, and reached the summit before the fog rolled in.'),
  ('a1000000-0000-4000-8000-000000000006', 'The telescope tracked Saturn all night; the rings were sharpest just after midnight when the air settled.'),
  ('a1000000-0000-4000-8000-000000000007', 'Replace the brake pads and rotors together, torque the caliper bolts to spec, and bed them in with gentle stops.'),
  ('a1000000-0000-4000-8000-000000000008', 'A good sourdough starter doubles in four hours, smells fruity, and floats a spoonful in water when ready.')
ON CONFLICT (id) DO NOTHING;

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM information_schema.tables
             WHERE table_schema = 'vectors' AND table_name = 'pending') THEN
    INSERT INTO vectors.pending (source_table, record_id, content)
    SELECT 'tool_notes', n.id::text, n.text FROM tools.notes n
    WHERE n.id::text LIKE 'a1000000-0000-4000-8000-%'
      AND NOT EXISTS (SELECT 1 FROM vectors.docs d
                      WHERE d.source_table = 'tool_notes' AND d.record_id = n.id::text)
    ON CONFLICT (source_table, record_id) DO NOTHING;
  END IF;
END $$;

-- ---------- RLS ----------
ALTER TABLE tools.notes ENABLE ROW LEVEL SECURITY;
ALTER TABLE tools.polls ENABLE ROW LEVEL SECURITY;
ALTER TABLE tools.drops ENABLE ROW LEVEL SECURITY;
ALTER TABLE tools.guestbook ENABLE ROW LEVEL SECURITY;
ALTER TABLE tools.bins ENABLE ROW LEVEL SECURITY;

-- notes / polls / bins: public demo data, readable by anyone;
-- writes go through the module (francobase_app policy below).
DROP POLICY IF EXISTS tools_notes_select ON tools.notes;
CREATE POLICY tools_notes_select ON tools.notes FOR SELECT
  TO anon, authenticated USING (true);
DROP POLICY IF EXISTS tools_polls_select ON tools.polls;
CREATE POLICY tools_polls_select ON tools.polls FOR SELECT
  TO anon, authenticated USING (true);
DROP POLICY IF EXISTS tools_bins_select ON tools.bins;
CREATE POLICY tools_bins_select ON tools.bins FOR SELECT
  TO anon, authenticated USING (true);

-- guestbook: public read; insert only as yourself (auth+RLS proof).
DROP POLICY IF EXISTS tools_guestbook_select ON tools.guestbook;
CREATE POLICY tools_guestbook_select ON tools.guestbook FOR SELECT
  TO anon, authenticated USING (true);
DROP POLICY IF EXISTS tools_guestbook_insert ON tools.guestbook;
CREATE POLICY tools_guestbook_insert ON tools.guestbook FOR INSERT
  TO authenticated
  WITH CHECK (user_id::text = COALESCE(NULLIF(current_setting('request.jwt.claims', true), ''), '{}')::jsonb ->> 'sub');

-- drops: metadata backend-only (file bytes behind signed URLs).
-- Trusted backend role: full access on every tools table.
DROP POLICY IF EXISTS tools_notes_app ON tools.notes;
CREATE POLICY tools_notes_app ON tools.notes FOR ALL
  TO francobase_app USING (true) WITH CHECK (true);
DROP POLICY IF EXISTS tools_polls_app ON tools.polls;
CREATE POLICY tools_polls_app ON tools.polls FOR ALL
  TO francobase_app USING (true) WITH CHECK (true);
DROP POLICY IF EXISTS tools_drops_app ON tools.drops;
CREATE POLICY tools_drops_app ON tools.drops FOR ALL
  TO francobase_app USING (true) WITH CHECK (true);
DROP POLICY IF EXISTS tools_guestbook_app ON tools.guestbook;
CREATE POLICY tools_guestbook_app ON tools.guestbook FOR ALL
  TO francobase_app USING (true) WITH CHECK (true);
DROP POLICY IF EXISTS tools_bins_app ON tools.bins;
CREATE POLICY tools_bins_app ON tools.bins FOR ALL
  TO francobase_app USING (true) WITH CHECK (true);

-- ---------- Grants (style of 016) ----------
GRANT USAGE ON SCHEMA tools TO anon, authenticated, service_role, francobase_app;
GRANT SELECT ON tools.notes, tools.polls, tools.bins, tools.guestbook TO anon;
GRANT SELECT, INSERT ON tools.guestbook TO authenticated;
GRANT SELECT ON tools.notes, tools.polls, tools.bins TO authenticated;
GRANT ALL ON tools.notes, tools.polls, tools.drops, tools.guestbook, tools.bins
  TO service_role;
GRANT ALL ON tools.notes, tools.polls, tools.drops, tools.guestbook, tools.bins
  TO francobase_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA tools TO service_role, francobase_app;
