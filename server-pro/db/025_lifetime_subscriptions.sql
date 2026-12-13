-- Explicit lifetime status, never a fabricated far-future timestamp.
ALTER TABLE vpn_subscriptions ADD COLUMN IF NOT EXISTS lifetime boolean NOT NULL DEFAULT false;
ALTER TABLE vpn_subscriptions ALTER COLUMN expires_at DROP NOT NULL;
ALTER TABLE vpn_subscriptions DROP CONSTRAINT IF EXISTS vpn_subscriptions_lifetime_check;
ALTER TABLE vpn_subscriptions ADD CONSTRAINT vpn_subscriptions_lifetime_check
 CHECK ((lifetime AND expires_at IS NULL AND plan_code IN ('standard','family')) OR
        (NOT lifetime AND expires_at IS NOT NULL AND isfinite(expires_at)));
ALTER TABLE vpn_subscription_events ADD COLUMN IF NOT EXISTS previous_lifetime boolean NOT NULL DEFAULT false;
ALTER TABLE vpn_subscription_events ADD COLUMN IF NOT EXISTS lifetime boolean NOT NULL DEFAULT false;
-- Preserve the view's four-column contract and dependencies. Rebuild after 024 on every run.
CREATE OR REPLACE VIEW vpn_entitlements AS
 SELECT a.id AS account_id,
 CASE WHEN (s.lifetime OR s.expires_at>now()) AND (p.enabled OR p.code IN ('pro','premium')) THEN p.code ELSE 'none' END AS plan_code,
 CASE WHEN (s.lifetime OR s.expires_at>now()) AND (p.enabled OR p.code IN ('pro','premium')) THEN s.expires_at ELSE NULL END AS expires_at,
 CASE WHEN (s.lifetime OR s.expires_at>now()) AND p.enabled AND p.code IN ('standard','medium','family')
      THEN CASE WHEN p.code='family' THEN GREATEST(p.key_limit,COALESCE(s.legacy_device_limit,0)) ELSE p.key_limit END
 WHEN (s.lifetime OR s.expires_at>now()) AND p.code IN ('pro','premium') THEN LEAST(a.vpn_key_limit,p.key_limit) ELSE 0 END AS effective_limit
 FROM accounts a LEFT JOIN vpn_subscriptions s ON s.account_id=a.id LEFT JOIN vpn_plans p ON p.code=s.plan_code;
