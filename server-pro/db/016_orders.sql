CREATE TABLE IF NOT EXISTS vpn_prices (
 plan_code text NOT NULL REFERENCES vpn_plans(code),
 days integer NOT NULL CHECK(days IN (30,90,365)),
 amount_minor integer NOT NULL CHECK(amount_minor BETWEEN 1 AND 100000000),
 currency text NOT NULL CHECK(currency='RUB'),
 enabled boolean NOT NULL DEFAULT true,
 updated_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(plan_code,days)
);
CREATE TABLE IF NOT EXISTS vpn_orders (
 id uuid PRIMARY KEY,
 account_id uuid REFERENCES accounts(id) ON DELETE SET NULL,
 plan_code text NOT NULL REFERENCES vpn_plans(code),
 days integer NOT NULL CHECK(days IN (30,90,365)),
 amount_minor integer NOT NULL CHECK(amount_minor BETWEEN 1 AND 100000000),
 currency text NOT NULL CHECK(currency='RUB'),
 status text NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','cancelled','expired','confirmed')),
 created_at timestamptz NOT NULL DEFAULT now(),
 expires_at timestamptz NOT NULL,
 confirmed_at timestamptz,
 payment_reference text UNIQUE,
 CHECK((status='confirmed')=(confirmed_at IS NOT NULL AND payment_reference IS NOT NULL))
);
CREATE UNIQUE INDEX IF NOT EXISTS vpn_one_pending_order ON vpn_orders(account_id) WHERE status='pending';
CREATE INDEX IF NOT EXISTS vpn_orders_account_idx ON vpn_orders(account_id,created_at DESC);
ALTER TABLE vpn_subscription_events DROP CONSTRAINT IF EXISTS vpn_subscription_events_source_check;
ALTER TABLE vpn_subscription_events ADD CONSTRAINT vpn_subscription_events_source_check CHECK(source IN ('admin','promo','gift','trial','manual_payment'));
