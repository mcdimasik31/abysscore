INSERT INTO vpn_plans(code,title,key_limit,price_minor) VALUES ('standard','STANDARD',4,NULL),('medium','MEDIUM',10,NULL),('family','FAMILY',20,NULL) ON CONFLICT(code) DO NOTHING;
UPDATE vpn_plans SET enabled=false WHERE code IN ('free','pro','premium');
CREATE TABLE IF NOT EXISTS vpn_access_keys (
 account_id uuid PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
 key_hash text NOT NULL UNIQUE CHECK(key_hash ~ '^[0-9a-f]{64}$'),
 created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS vpn_access_devices (
 id uuid PRIMARY KEY,
 account_id uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
 token_hash text NOT NULL UNIQUE CHECK(token_hash ~ '^[0-9a-f]{64}$'),
 name text NOT NULL CHECK(char_length(name) BETWEEN 1 AND 80),
 created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS access_devices_account_idx ON vpn_access_devices(account_id,created_at,id);
CREATE OR REPLACE VIEW vpn_entitlements AS
 SELECT a.id AS account_id,
 CASE WHEN s.expires_at>now() AND (p.enabled OR p.code IN ('pro','premium')) THEN p.code ELSE 'none' END AS plan_code,
 CASE WHEN s.expires_at>now() AND (p.enabled OR p.code IN ('pro','premium')) THEN s.expires_at ELSE NULL END AS expires_at,
 CASE WHEN s.expires_at>now() AND p.enabled AND p.code IN ('standard','medium','family') THEN p.key_limit
 WHEN s.expires_at>now() AND p.code IN ('pro','premium') THEN LEAST(a.vpn_key_limit,p.key_limit) ELSE 0 END AS effective_limit
 FROM accounts a LEFT JOIN vpn_subscriptions s ON s.account_id=a.id LEFT JOIN vpn_plans p ON p.code=s.plan_code;
CREATE OR REPLACE VIEW vpn_eligible_requests AS
 SELECT ranked.id FROM (
 SELECT r.id,e.effective_limit,row_number() OVER(PARTITION BY r.account_id ORDER BY r.created_at,r.id) AS position
 FROM vpn_enrollment_requests r JOIN vpn_entitlements e ON e.account_id=r.account_id
 JOIN accounts a ON a.id=r.account_id WHERE NOT a.disabled AND e.plan_code IN ('pro','premium')
 ) ranked WHERE ranked.position<=ranked.effective_limit;
