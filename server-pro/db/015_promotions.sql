CREATE TABLE IF NOT EXISTS vpn_promotions (
 id uuid PRIMARY KEY,
 code_hash text NOT NULL UNIQUE CHECK(code_hash ~ '^[0-9a-f]{64}$'),
 kind text NOT NULL CHECK(kind IN ('promo','gift','trial')),
 plan_code text NOT NULL REFERENCES vpn_plans(code),
 days integer NOT NULL CHECK(days BETWEEN 1 AND 366),
 max_uses integer NOT NULL CHECK(max_uses BETWEEN 1 AND 10000),
 uses integer NOT NULL DEFAULT 0 CHECK(uses>=0 AND uses<=max_uses),
 expires_at timestamptz NOT NULL,
 disabled boolean NOT NULL DEFAULT false,
 created_at timestamptz NOT NULL DEFAULT now(),
 CHECK(kind<>'gift' OR max_uses=1),
 CHECK(kind<>'trial' OR (plan_code='standard' AND days<=7))
);
CREATE TABLE IF NOT EXISTS vpn_promotion_redemptions (
 promotion_id uuid NOT NULL REFERENCES vpn_promotions(id) ON DELETE RESTRICT,
 account_id uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
 kind text NOT NULL CHECK(kind IN ('promo','gift','trial')),
 created_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(promotion_id,account_id)
);
CREATE UNIQUE INDEX IF NOT EXISTS vpn_one_trial_per_account ON vpn_promotion_redemptions(account_id) WHERE kind='trial';
ALTER TABLE vpn_subscription_events ADD COLUMN IF NOT EXISTS source text NOT NULL DEFAULT 'admin' CHECK(source IN ('admin','promo','gift','trial'));
