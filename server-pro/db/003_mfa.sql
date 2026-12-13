ALTER TABLE accounts ADD COLUMN IF NOT EXISTS mfa_secret text;
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS mfa_last_step bigint NOT NULL DEFAULT -1;
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS mfa_failures integer NOT NULL DEFAULT 0;
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS mfa_blocked_until timestamptz;
CREATE TABLE IF NOT EXISTS mfa_pending (
    account_id uuid PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
    session_id uuid NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    encrypted_secret text NOT NULL,
    expires_at timestamptz NOT NULL,
    failures integer NOT NULL DEFAULT 0
);
ALTER TABLE account_events DROP CONSTRAINT IF EXISTS account_events_event_type_check;
ALTER TABLE account_events ADD CONSTRAINT account_events_event_type_check CHECK
(event_type IN ('register','login','password_change','recovery','codes_created','session_revoked','mfa_enabled','mfa_disabled'));
