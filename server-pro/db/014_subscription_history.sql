CREATE TABLE IF NOT EXISTS vpn_subscription_events (
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 account_id uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
 kind text NOT NULL CHECK(kind IN ('grant','renew','upgrade','cancel')),
 previous_plan text REFERENCES vpn_plans(code),
 plan_code text REFERENCES vpn_plans(code),
 previous_expires_at timestamptz,
 expires_at timestamptz,
 added_days integer CHECK(added_days BETWEEN 1 AND 366),
 created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS subscription_events_account_idx ON vpn_subscription_events(account_id,id DESC);
