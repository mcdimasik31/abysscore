CREATE TABLE IF NOT EXISTS vpn_nodes (
  server_id uuid PRIMARY KEY REFERENCES vpn_servers(id) ON DELETE CASCADE,
  token_hash text NOT NULL UNIQUE CHECK (token_hash ~ '^[0-9a-f]{64}$'),
  interface_name text NOT NULL CHECK (interface_name ~ '^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$'),
  server_public_key text NOT NULL CHECK (server_public_key ~ '^[A-Za-z0-9+/]{43}=$'),
  pool_prefix text NOT NULL,
  capacity integer NOT NULL CHECK (capacity BETWEEN 1 AND 253),
  last_seen_at timestamptz,
  local_peer_count integer CHECK (local_peer_count >= 0),
  agent_version text
);
CREATE TABLE IF NOT EXISTS vpn_address_reservations (
  request_id uuid PRIMARY KEY REFERENCES vpn_enrollment_requests(id) ON DELETE CASCADE,
  server_id uuid NOT NULL REFERENCES vpn_nodes(server_id) ON DELETE RESTRICT,
  slot integer NOT NULL CHECK (slot BETWEEN 2 AND 254),
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE(server_id,slot)
);
