ALTER TABLE vpn_nodes ADD COLUMN IF NOT EXISTS provision_enabled boolean NOT NULL DEFAULT false;
CREATE TABLE IF NOT EXISTS vpn_managed_peers (
 id uuid PRIMARY KEY,
 request_id uuid UNIQUE REFERENCES vpn_enrollment_requests(id) ON DELETE SET NULL,
 server_id uuid NOT NULL REFERENCES vpn_nodes(server_id) ON DELETE RESTRICT,
 public_key text NOT NULL CHECK (public_key ~ '^[A-Za-z0-9+/]{43}=$'),
 slot integer NOT NULL CHECK (slot BETWEEN 2 AND 254),
 revoked boolean NOT NULL DEFAULT false,
 confirmed_state text CHECK (confirmed_state IN ('present','absent')),
 confirmed_at timestamptz,
 created_at timestamptz NOT NULL DEFAULT now(),
 UNIQUE(server_id,public_key),
 UNIQUE(server_id,slot)
);
-- Tombstones are deliberately retained: no managed address is reused in this alpha.
CREATE INDEX IF NOT EXISTS managed_peers_server_idx ON vpn_managed_peers(server_id);
