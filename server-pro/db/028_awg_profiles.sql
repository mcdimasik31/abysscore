-- Shared AWG parameters include a secret header key. Never store their plaintext in SQL.
ALTER TABLE vpn_nodes ADD COLUMN IF NOT EXISTS awg_profile_ciphertext text;
ALTER TABLE vpn_nodes ADD COLUMN IF NOT EXISTS awg_profile_hash text;
ALTER TABLE vpn_nodes ADD COLUMN IF NOT EXISTS awg_confirmed_profile_hash text;
DO $$ BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_constraint WHERE conrelid='vpn_nodes'::regclass AND conname='vpn_nodes_awg_profile_valid') THEN
  ALTER TABLE vpn_nodes ADD CONSTRAINT vpn_nodes_awg_profile_valid CHECK(
   (awg_profile_ciphertext IS NULL AND awg_profile_hash IS NULL AND awg_confirmed_profile_hash IS NULL)
   OR (awg_profile_ciphertext IS NOT NULL AND awg_profile_hash IS NOT NULL
       AND length(awg_profile_ciphertext) BETWEEN 43 AND 4096 AND awg_profile_ciphertext LIKE 'v1:%'
       AND awg_profile_hash ~ '^[0-9a-f]{64}$'
       AND (awg_confirmed_profile_hash IS NULL OR awg_confirmed_profile_hash=awg_profile_hash))
  );
 END IF;
END $$;
