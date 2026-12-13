CREATE TABLE IF NOT EXISTS vpn_servers (
 id uuid PRIMARY KEY,
 name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 80),
 country_code text NOT NULL CHECK (country_code ~ '^[A-Z]{2}$'),
 city text NOT NULL CHECK (char_length(city) BETWEEN 1 AND 80),
 protocol text NOT NULL CHECK (protocol IN ('WireGuard','AmneziaWG')),
 enabled boolean NOT NULL DEFAULT false,
 accepting_requests boolean NOT NULL DEFAULT false,
 health text NOT NULL DEFAULT 'unknown' CHECK (health IN ('unknown','online','offline','maintenance')),
 health_checked_at timestamptz,
 created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS vpn_enrollment_requests (
 id uuid PRIMARY KEY,
 account_id uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
 server_id uuid NOT NULL REFERENCES vpn_servers(id) ON DELETE RESTRICT,
 public_key text NOT NULL CHECK (public_key ~ '^[A-Za-z0-9+/]{43}=$'),
 device_name text NOT NULL CHECK (char_length(device_name) BETWEEN 1 AND 80),
 created_at timestamptz NOT NULL DEFAULT now(),
 UNIQUE(server_id,public_key)
);
CREATE INDEX IF NOT EXISTS vpn_requests_account_idx ON vpn_enrollment_requests(account_id);
