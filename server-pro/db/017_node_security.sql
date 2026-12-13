ALTER TABLE vpn_nodes ADD COLUMN IF NOT EXISTS token_rotated_at timestamptz;
