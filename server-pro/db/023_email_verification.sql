-- Additive, idempotent migration: existing accounts and sessions are preserved.
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS email text;
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS email_verified_at timestamptz;
CREATE UNIQUE INDEX IF NOT EXISTS accounts_email_unique ON accounts (lower(email)) WHERE email IS NOT NULL;

CREATE TABLE IF NOT EXISTS email_registration_pending (
  id_hash text PRIMARY KEY CHECK (id_hash ~ '^[0-9a-f]{64}$'),
  username text NOT NULL CHECK (username ~ '^[a-z0-9_]{3,32}$'),
  email text NOT NULL CHECK (length(email) BETWEEN 3 AND 254 AND email=lower(email)),
  password_hash text NOT NULL,
  device_name text NOT NULL,
  code_hash text NOT NULL CHECK (code_hash ~ '^[0-9a-f]{64}$'),
  attempts integer NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 5),
  sent_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  expires_at timestamptz NOT NULL DEFAULT clock_timestamp()+interval '15 minutes'
);
CREATE INDEX IF NOT EXISTS email_registration_pending_expiry ON email_registration_pending(expires_at);

CREATE TABLE IF NOT EXISTS email_registration_limits (
  identity_hash text PRIMARY KEY CHECK (identity_hash ~ '^[0-9a-f]{64}$'),
  attempts integer NOT NULL CHECK (attempts>0),
  expires_at timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS email_registration_limits_expiry ON email_registration_limits(expires_at);
