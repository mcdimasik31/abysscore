-- Old hashes are unchanged; existing devices and sessions are not modified.
ALTER TABLE vpn_access_keys ADD COLUMN IF NOT EXISTS key_version smallint NOT NULL DEFAULT 1;
ALTER TABLE vpn_access_keys DROP CONSTRAINT IF EXISTS vpn_access_keys_version_check;
ALTER TABLE vpn_access_keys ADD CONSTRAINT vpn_access_keys_version_check CHECK(key_version IN (1,2));
-- All new keys must explicitly use the new format, including direct insertions.
ALTER TABLE vpn_access_keys ALTER COLUMN key_version SET DEFAULT 2;
