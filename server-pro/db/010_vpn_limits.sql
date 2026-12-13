ALTER TABLE accounts ADD COLUMN IF NOT EXISTS vpn_key_limit integer NOT NULL DEFAULT 5 CHECK(vpn_key_limit BETWEEN 0 AND 20);
ALTER TABLE admin_audit ADD COLUMN IF NOT EXISTS details jsonb NOT NULL DEFAULT '{}'::jsonb;
