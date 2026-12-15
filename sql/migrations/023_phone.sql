-- 023_phone.sql — phone OTP codes. Idempotent.
ALTER TABLE auth.users ADD COLUMN IF NOT EXISTS phone text;
CREATE TABLE IF NOT EXISTS auth.phone_otps (
  phone text PRIMARY KEY, code_hash text NOT NULL,
  attempts int NOT NULL DEFAULT 0,
  expires_at timestamptz NOT NULL DEFAULT now() + interval '10 minutes'
);
ALTER TABLE auth.phone_otps ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON auth.phone_otps FROM PUBLIC;
DO $$ BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'francobase_app') THEN
    EXECUTE 'GRANT SELECT, INSERT, UPDATE, DELETE ON auth.phone_otps TO francobase_app';
    IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname='auth'
                   AND tablename='phone_otps' AND policyname='phone_otps_app_all') THEN
      EXECUTE 'CREATE POLICY phone_otps_app_all ON auth.phone_otps TO francobase_app USING (true) WITH CHECK (true)';
    END IF;
  END IF;
END $$;
