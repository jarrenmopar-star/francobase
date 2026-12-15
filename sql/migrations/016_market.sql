-- FrancoBase 016 — VaultMarket marketplace schema (2026-12-06).
-- API-first marketplace for AI builders: sellers list datasets / prompt
-- packs / skill files; buyers subscribe for semantic search + downloads.
-- Additive + idempotent: safe to run twice, touches no existing tables.
-- NOTE: PostgREST db-schemas is "public" only, so market.* is not exposed
-- via REST — the market module (modules/market) is the gate, running row
-- ops as the caller's role or as francobase_app/service_role.
-- uid pattern matches 004/014: JWT sub from request.jwt.claims.
-- service_role bypasses RLS (ALTER ROLE in 002). francobase_app is the
-- trusted backend role (core/modules) and gets an explicit all-access
-- policy per table, same trust level as storage in 002/014.
CREATE SCHEMA IF NOT EXISTS market;

CREATE TABLE IF NOT EXISTS market.sellers (
  user_id UUID PRIMARY KEY REFERENCES auth.users (id) ON DELETE CASCADE,
  display_name TEXT NOT NULL DEFAULT '',
  payout_email TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- seller_id references market.sellers: a seller profile row must exist
-- before listing (module upserts it on first listing / profile save).
CREATE TABLE IF NOT EXISTS market.listings (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  seller_id UUID NOT NULL REFERENCES market.sellers (user_id) ON DELETE CASCADE,
  title TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  category TEXT NOT NULL DEFAULT '',
  price_cents INT NOT NULL DEFAULT 0 CHECK (price_cents >= 0),
  status TEXT NOT NULL DEFAULT 'draft'
    CHECK (status IN ('draft', 'published', 'flagged')),
  sample_text TEXT NOT NULL DEFAULT '',
  downloads_count INT NOT NULL DEFAULT 0,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS market.listing_files (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  listing_id UUID NOT NULL REFERENCES market.listings (id) ON DELETE CASCADE,
  storage_path TEXT NOT NULL,
  filename TEXT NOT NULL DEFAULT '',
  size_bytes BIGINT NOT NULL DEFAULT 0,
  mime TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS market.subscriptions (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES auth.users (id) ON DELETE CASCADE,
  plan TEXT NOT NULL DEFAULT 'free' CHECK (plan IN ('free', 'pro')),
  status TEXT NOT NULL DEFAULT 'active',
  current_period_end TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS market.downloads (
  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  user_id UUID NOT NULL REFERENCES auth.users (id) ON DELETE CASCADE,
  listing_id UUID NOT NULL REFERENCES market.listings (id) ON DELETE CASCADE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS market.api_keys (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES auth.users (id) ON DELETE CASCADE,
  key_hash TEXT NOT NULL UNIQUE,
  label TEXT NOT NULL DEFAULT '',
  last_used_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  revoked_at TIMESTAMPTZ
);

-- No FKs on activity: events survive listing/user deletion.
CREATE TABLE IF NOT EXISTS market.activity (
  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  kind TEXT NOT NULL,
  listing_id UUID,
  actor_id UUID,
  detail JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS market_listings_status_category_idx
  ON market.listings (status, category);
CREATE INDEX IF NOT EXISTS market_listings_seller_idx
  ON market.listings (seller_id);
CREATE INDEX IF NOT EXISTS market_listing_files_listing_idx
  ON market.listing_files (listing_id);
CREATE INDEX IF NOT EXISTS market_downloads_user_created_idx
  ON market.downloads (user_id, created_at);
CREATE INDEX IF NOT EXISTS market_api_keys_user_idx
  ON market.api_keys (user_id);
CREATE INDEX IF NOT EXISTS market_activity_created_idx
  ON market.activity (created_at DESC);

-- updated_at maintenance for listings.
CREATE OR REPLACE FUNCTION market.touch_updated_at() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  NEW.updated_at = now();
  RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS market_listings_touch ON market.listings;
CREATE TRIGGER market_listings_touch
  BEFORE UPDATE ON market.listings
  FOR EACH ROW EXECUTE FUNCTION market.touch_updated_at();

-- Private storage bucket for listing files (signed-URL downloads only).
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM information_schema.tables
             WHERE table_schema = 'storage' AND table_name = 'buckets') THEN
    INSERT INTO storage.buckets (id, name, public) VALUES ('market', 'market', false)
      ON CONFLICT (id) DO NOTHING;
  END IF;
END $$;

-- ---------- RLS ----------
ALTER TABLE market.sellers ENABLE ROW LEVEL SECURITY;
ALTER TABLE market.listings ENABLE ROW LEVEL SECURITY;
ALTER TABLE market.listing_files ENABLE ROW LEVEL SECURITY;
ALTER TABLE market.subscriptions ENABLE ROW LEVEL SECURITY;
ALTER TABLE market.downloads ENABLE ROW LEVEL SECURITY;
ALTER TABLE market.api_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE market.activity ENABLE ROW LEVEL SECURITY;

-- sellers: public profiles; owner writes own row.
DROP POLICY IF EXISTS market_sellers_select ON market.sellers;
CREATE POLICY market_sellers_select ON market.sellers FOR SELECT
  TO anon, authenticated USING (true);
DROP POLICY IF EXISTS market_sellers_insert ON market.sellers;
CREATE POLICY market_sellers_insert ON market.sellers FOR INSERT
  TO authenticated
  WITH CHECK (user_id::text = COALESCE(NULLIF(current_setting('request.jwt.claims', true), ''), '{}')::jsonb ->> 'sub');
DROP POLICY IF EXISTS market_sellers_update ON market.sellers;
CREATE POLICY market_sellers_update ON market.sellers FOR UPDATE
  TO authenticated
  USING (user_id::text = COALESCE(NULLIF(current_setting('request.jwt.claims', true), ''), '{}')::jsonb ->> 'sub')
  WITH CHECK (user_id::text = COALESCE(NULLIF(current_setting('request.jwt.claims', true), ''), '{}')::jsonb ->> 'sub');
DROP POLICY IF EXISTS market_sellers_delete ON market.sellers;
CREATE POLICY market_sellers_delete ON market.sellers FOR DELETE
  TO authenticated
  USING (user_id::text = COALESCE(NULLIF(current_setting('request.jwt.claims', true), ''), '{}')::jsonb ->> 'sub');

-- listings: published are public; owner full access (incl. own drafts).
DROP POLICY IF EXISTS market_listings_select_public ON market.listings;
CREATE POLICY market_listings_select_public ON market.listings FOR SELECT
  TO anon, authenticated USING (status = 'published');
DROP POLICY IF EXISTS market_listings_owner ON market.listings;
CREATE POLICY market_listings_owner ON market.listings FOR ALL
  TO authenticated
  USING (seller_id::text = COALESCE(NULLIF(current_setting('request.jwt.claims', true), ''), '{}')::jsonb ->> 'sub')
  WITH CHECK (seller_id::text = COALESCE(NULLIF(current_setting('request.jwt.claims', true), ''), '{}')::jsonb ->> 'sub');

-- listing_files: metadata visible when parent listing is published or
-- owned; writes owner-only. File bytes stay behind signed URLs.
DROP POLICY IF EXISTS market_listing_files_select ON market.listing_files;
CREATE POLICY market_listing_files_select ON market.listing_files FOR SELECT
  TO anon, authenticated
  USING (EXISTS (
    SELECT 1 FROM market.listings l
    WHERE l.id = listing_id
      AND (l.status = 'published'
           OR l.seller_id::text = COALESCE(NULLIF(current_setting('request.jwt.claims', true), ''), '{}')::jsonb ->> 'sub')
  ));
DROP POLICY IF EXISTS market_listing_files_owner ON market.listing_files;
CREATE POLICY market_listing_files_owner ON market.listing_files FOR ALL
  TO authenticated
  USING (EXISTS (
    SELECT 1 FROM market.listings l
    WHERE l.id = listing_id
      AND l.seller_id::text = COALESCE(NULLIF(current_setting('request.jwt.claims', true), ''), '{}')::jsonb ->> 'sub'
  ))
  WITH CHECK (EXISTS (
    SELECT 1 FROM market.listings l
    WHERE l.id = listing_id
      AND l.seller_id::text = COALESCE(NULLIF(current_setting('request.jwt.claims', true), ''), '{}')::jsonb ->> 'sub'
  ));

-- subscriptions / downloads / api_keys: owner-only SELECT; writes are
-- backend-only (francobase_app / service_role policies below).
DROP POLICY IF EXISTS market_subscriptions_select_owner ON market.subscriptions;
CREATE POLICY market_subscriptions_select_owner ON market.subscriptions FOR SELECT
  TO authenticated
  USING (user_id::text = COALESCE(NULLIF(current_setting('request.jwt.claims', true), ''), '{}')::jsonb ->> 'sub');
DROP POLICY IF EXISTS market_downloads_select_owner ON market.downloads;
CREATE POLICY market_downloads_select_owner ON market.downloads FOR SELECT
  TO authenticated
  USING (user_id::text = COALESCE(NULLIF(current_setting('request.jwt.claims', true), ''), '{}')::jsonb ->> 'sub');
DROP POLICY IF EXISTS market_api_keys_select_owner ON market.api_keys;
CREATE POLICY market_api_keys_select_owner ON market.api_keys FOR SELECT
  TO authenticated
  USING (user_id::text = COALESCE(NULLIF(current_setting('request.jwt.claims', true), ''), '{}')::jsonb ->> 'sub');

-- activity: public feed; writes backend-only.
DROP POLICY IF EXISTS market_activity_select ON market.activity;
CREATE POLICY market_activity_select ON market.activity FOR SELECT
  TO anon, authenticated USING (true);

-- Trusted backend role: full access on every market table.
DROP POLICY IF EXISTS market_sellers_app ON market.sellers;
CREATE POLICY market_sellers_app ON market.sellers FOR ALL
  TO francobase_app USING (true) WITH CHECK (true);
DROP POLICY IF EXISTS market_listings_app ON market.listings;
CREATE POLICY market_listings_app ON market.listings FOR ALL
  TO francobase_app USING (true) WITH CHECK (true);
DROP POLICY IF EXISTS market_listing_files_app ON market.listing_files;
CREATE POLICY market_listing_files_app ON market.listing_files FOR ALL
  TO francobase_app USING (true) WITH CHECK (true);
DROP POLICY IF EXISTS market_subscriptions_app ON market.subscriptions;
CREATE POLICY market_subscriptions_app ON market.subscriptions FOR ALL
  TO francobase_app USING (true) WITH CHECK (true);
DROP POLICY IF EXISTS market_downloads_app ON market.downloads;
CREATE POLICY market_downloads_app ON market.downloads FOR ALL
  TO francobase_app USING (true) WITH CHECK (true);
DROP POLICY IF EXISTS market_api_keys_app ON market.api_keys;
CREATE POLICY market_api_keys_app ON market.api_keys FOR ALL
  TO francobase_app USING (true) WITH CHECK (true);
DROP POLICY IF EXISTS market_activity_app ON market.activity;
CREATE POLICY market_activity_app ON market.activity FOR ALL
  TO francobase_app USING (true) WITH CHECK (true);

-- ---------- Grants (style of 002/014/015) ----------
GRANT USAGE ON SCHEMA market TO anon, authenticated, service_role, francobase_app;
GRANT SELECT ON market.sellers, market.listings, market.listing_files, market.activity TO anon;
GRANT SELECT, INSERT, UPDATE, DELETE ON market.sellers, market.listings, market.listing_files TO authenticated;
GRANT SELECT ON market.subscriptions, market.downloads, market.api_keys, market.activity TO authenticated;
GRANT ALL ON market.sellers, market.listings, market.listing_files,
  market.subscriptions, market.downloads, market.api_keys, market.activity
  TO service_role;
GRANT ALL ON market.sellers, market.listings, market.listing_files,
  market.subscriptions, market.downloads, market.api_keys, market.activity
  TO francobase_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA market TO service_role, francobase_app;
