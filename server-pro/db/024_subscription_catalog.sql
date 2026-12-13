-- Catalog v2. Preserve active subscriptions, existing device tokens, orders and history.
-- The migration runner executes the SQL files in one transaction on every invocation.
CREATE TABLE IF NOT EXISTS vpn_catalog_migrations (
 version integer PRIMARY KEY,
 applied_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE vpn_subscriptions ADD COLUMN IF NOT EXISTS legacy_device_limit integer CHECK (legacy_device_limit BETWEEN 1 AND 20);
ALTER TABLE vpn_orders ADD COLUMN IF NOT EXISTS legacy_device_limit integer CHECK (legacy_device_limit BETWEEN 1 AND 20);
ALTER TABLE vpn_promotions ADD COLUMN IF NOT EXISTS legacy_device_limit integer CHECK (legacy_device_limit BETWEEN 1 AND 20);

-- Old durations remain valid in historical records. The API only accepts the new sale terms.
ALTER TABLE vpn_prices DROP CONSTRAINT IF EXISTS vpn_prices_days_check;
ALTER TABLE vpn_prices ADD CONSTRAINT vpn_prices_days_check CHECK(days IN (7,14,30,60,90,180,360,365));
ALTER TABLE vpn_orders DROP CONSTRAINT IF EXISTS vpn_orders_days_check;
ALTER TABLE vpn_orders ADD CONSTRAINT vpn_orders_days_check CHECK(days IN (7,14,30,60,90,180,360,365));

DO $catalog$
BEGIN
 IF NOT EXISTS (SELECT 1 FROM vpn_catalog_migrations WHERE version=2) THEN
  -- Grandfather the old FAMILY allowance until the existing subscription lapses or is cancelled.
  -- Existing pending orders and unused promotions retain the allowance originally offered.
  UPDATE vpn_subscriptions s SET legacy_device_limit=p.key_limit
   FROM vpn_plans p WHERE p.code=s.plan_code AND s.plan_code='family' AND s.expires_at>now();
  UPDATE vpn_orders o SET legacy_device_limit=p.key_limit
   FROM vpn_plans p WHERE p.code=o.plan_code AND o.plan_code='family' AND o.status='pending' AND o.expires_at>now();
  UPDATE vpn_promotions r SET legacy_device_limit=p.key_limit
   FROM vpn_plans p WHERE p.code=r.plan_code AND r.plan_code='family' AND NOT r.disabled AND r.expires_at>now() AND r.uses<r.max_uses;
  UPDATE vpn_plans SET title='STANDART',key_limit=5 WHERE code='standard';
  UPDATE vpn_plans SET title='FAMILY',key_limit=10 WHERE code='family';
  -- MEDIUM remains enabled for existing rights and promised grants, but not offered in the sales API.
  UPDATE vpn_prices SET enabled=false WHERE plan_code NOT IN ('standard','family') OR days NOT IN (7,14,30,60,90,180,360);
  INSERT INTO vpn_prices(plan_code,days,amount_minor,currency,enabled) VALUES
 ('standard',7,9000,'RUB',true),
 ('standard',14,15000,'RUB',true),
 ('standard',30,29000,'RUB',true),
 ('standard',60,49000,'RUB',true),
 ('standard',90,69000,'RUB',true),
 ('standard',180,119000,'RUB',true),
 ('standard',360,239000,'RUB',true),
 ('family',7,18000,'RUB',true),
 ('family',14,30000,'RUB',true),
 ('family',30,49000,'RUB',true),
 ('family',60,69000,'RUB',true),
 ('family',90,89000,'RUB',true),
 ('family',180,159000,'RUB',true),
 ('family',360,319000,'RUB',true)
  ON CONFLICT(plan_code,days) DO UPDATE SET amount_minor=EXCLUDED.amount_minor,currency=EXCLUDED.currency,enabled=EXCLUDED.enabled,updated_at=now();
  INSERT INTO vpn_catalog_migrations(version) VALUES(2);
 END IF;
END
$catalog$;

-- Rebuild after earlier repeatable migrations replace this view. Keep its existing column types/order.
CREATE OR REPLACE VIEW vpn_entitlements AS
 SELECT a.id AS account_id,
 CASE WHEN s.expires_at>now() AND (p.enabled OR p.code IN ('pro','premium')) THEN p.code ELSE 'none' END AS plan_code,
 CASE WHEN s.expires_at>now() AND (p.enabled OR p.code IN ('pro','premium')) THEN s.expires_at ELSE NULL END AS expires_at,
 CASE WHEN s.expires_at>now() AND p.enabled AND p.code IN ('standard','medium','family')
      THEN CASE WHEN p.code='family' THEN GREATEST(p.key_limit,COALESCE(s.legacy_device_limit,0)) ELSE p.key_limit END
 WHEN s.expires_at>now() AND p.code IN ('pro','premium') THEN LEAST(a.vpn_key_limit,p.key_limit) ELSE 0 END AS effective_limit
 FROM accounts a LEFT JOIN vpn_subscriptions s ON s.account_id=a.id LEFT JOIN vpn_plans p ON p.code=s.plan_code;
