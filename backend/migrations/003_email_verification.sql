BEGIN;
SET LOCAL search_path TO abysscore;
CREATE TABLE IF NOT EXISTS pending_registrations (
  id_hash char(64) PRIMARY KEY,
  email varchar(254) NOT NULL,
  username varchar(24) NOT NULL,
  password_hash text NOT NULL,
  existing_user_id uuid REFERENCES users(id) ON DELETE CASCADE,
  code_hash char(64) NOT NULL,
  attempts smallint NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 5),
  expires_at timestamptz NOT NULL,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX IF NOT EXISTS pending_registration_expiry ON pending_registrations(expires_at);
COMMIT;
