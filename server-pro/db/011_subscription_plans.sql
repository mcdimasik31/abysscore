CREATE TABLE IF NOT EXISTS vpn_plans (
 code text PRIMARY KEY CHECK(code ~ '^[a-z0-9_]{1,24}$'),
 title text NOT NULL CHECK(char_length(title) BETWEEN 1 AND 80),
 key_limit integer NOT NULL CHECK(key_limit BETWEEN 0 AND 20),
 price_minor integer CHECK(price_minor >= 0),
 currency text NOT NULL DEFAULT 'RUB' CHECK(currency ~ '^[A-Z]{3}$'),
 enabled boolean NOT NULL DEFAULT true
);
INSERT INTO vpn_plans(code,title,key_limit,price_minor) VALUES
 ('free','FREE',5,0),('pro','PRO',10,NULL),('premium','PREMIUM',20,NULL)
 ON CONFLICT(code) DO NOTHING;
CREATE TABLE IF NOT EXISTS vpn_subscriptions (
 account_id uuid PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
 plan_code text NOT NULL REFERENCES vpn_plans(code),
 expires_at timestamptz NOT NULL,
 granted_at timestamptz NOT NULL DEFAULT now(),
 granted_by uuid
);
-- Existing individual limits remain a hard ceiling, including after a plan change.
CREATE OR REPLACE VIEW vpn_entitlements AS
 SELECT a.id AS account_id,
 CASE WHEN s.expires_at>now() AND p.enabled THEN p.code ELSE 'free' END AS plan_code,
 CASE WHEN s.expires_at>now() AND p.enabled THEN s.expires_at ELSE NULL END AS expires_at,
 LEAST(a.vpn_key_limit,CASE WHEN s.expires_at>now() AND p.enabled THEN p.key_limit ELSE f.key_limit END) AS effective_limit
 FROM accounts a CROSS JOIN vpn_plans f
 LEFT JOIN vpn_subscriptions s ON s.account_id=a.id
 LEFT JOIN vpn_plans p ON p.code=s.plan_code
 WHERE f.code='free';
CREATE OR REPLACE VIEW vpn_eligible_requests AS
 SELECT ranked.id FROM (
 SELECT r.id,e.effective_limit,row_number() OVER(PARTITION BY r.account_id ORDER BY r.created_at,r.id) AS position
 FROM vpn_enrollment_requests r JOIN vpn_entitlements e ON e.account_id=r.account_id
 JOIN accounts a ON a.id=r.account_id WHERE NOT a.disabled
 ) ranked WHERE ranked.position<=ranked.effective_limit;
