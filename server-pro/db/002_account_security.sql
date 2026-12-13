CREATE TABLE IF NOT EXISTS recovery_codes (
    account_id uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    code_hash text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (account_id, code_hash)
);
CREATE TABLE IF NOT EXISTS account_events (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    account_id uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    event_type text NOT NULL CHECK (event_type IN ('register','login','password_change','recovery','codes_created','session_revoked')),
    device_name text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS account_events_account_idx ON account_events(account_id, id DESC);
