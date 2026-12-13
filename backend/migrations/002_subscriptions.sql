BEGIN;
SET LOCAL search_path TO abysscore;
CREATE TABLE IF NOT EXISTS user_roles (
  user_id uuid PRIMARY KEY REFERENCES users(id),
  role text NOT NULL CHECK (role = 'admin')
);
CREATE TABLE IF NOT EXISTS access_keys (
  key_hash char(64) PRIMARY KEY,
  kind text NOT NULL CHECK (kind IN ('subscription', 'invite')),
  suffix char(4) NOT NULL,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE IF NOT EXISTS subscriptions (
  id uuid PRIMARY KEY,
  owner_user_id uuid NOT NULL REFERENCES users(id),
  plan text NOT NULL CHECK (plan IN ('STANDART', 'FAMILY')),
  device_limit smallint NOT NULL,
  key_hash char(64) NOT NULL UNIQUE REFERENCES access_keys(key_hash),
  starts_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  expires_at timestamptz,
  lifetime boolean NOT NULL DEFAULT false,
  revoked_at timestamptz,
  expiry_queued_at timestamptz,
  CHECK ((plan='STANDART' AND device_limit=5) OR (plan='FAMILY' AND device_limit=10)),
  CHECK ((lifetime AND expires_at IS NULL) OR
    (NOT lifetime AND expires_at IS NOT NULL AND expires_at > starts_at))
);
CREATE INDEX IF NOT EXISTS subscriptions_owner ON subscriptions(owner_user_id);
CREATE TABLE IF NOT EXISTS subscription_grants (
  id uuid PRIMARY KEY,
  subscription_id uuid NOT NULL REFERENCES subscriptions(id),
  actor_user_id uuid NOT NULL REFERENCES users(id),
  request_id uuid NOT NULL UNIQUE,
  request_hash char(64) NOT NULL,
  duration_days smallint CHECK (duration_days IN (7,14,30,60,90,180,360)),
  amount_kopecks integer NOT NULL CHECK (amount_kopecks >= 0),
  reason varchar(200) NOT NULL,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE IF NOT EXISTS device_invites (
  id uuid PRIMARY KEY,
  subscription_id uuid NOT NULL REFERENCES subscriptions(id),
  key_hash char(64) NOT NULL UNIQUE REFERENCES access_keys(key_hash),
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  expires_at timestamptz NOT NULL,
  consumed_at timestamptz,
  revoked_at timestamptz,
  CHECK (expires_at > created_at),
  CHECK (NOT (consumed_at IS NOT NULL AND revoked_at IS NOT NULL))
);
CREATE UNIQUE INDEX IF NOT EXISTS one_pending_invite ON device_invites(subscription_id)
  WHERE consumed_at IS NULL AND revoked_at IS NULL;
CREATE TABLE IF NOT EXISTS subscription_devices (
  id uuid PRIMARY KEY,
  subscription_id uuid NOT NULL REFERENCES subscriptions(id),
  user_id uuid NOT NULL REFERENCES users(id),
  installation_id uuid NOT NULL,
  name varchar(80) NOT NULL,
  platform text NOT NULL CHECK (platform IN ('android','ios')),
  public_key char(44) NOT NULL,
  invite_id uuid UNIQUE REFERENCES device_invites(id),
  joined_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  revoked_at timestamptz,
  revoke_reason text CHECK (revoke_reason IN ('owner','expired'))
);
CREATE UNIQUE INDEX IF NOT EXISTS one_active_installation ON subscription_devices(user_id,installation_id)
  WHERE revoked_at IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS one_active_peer_key ON subscription_devices(public_key)
  WHERE revoked_at IS NULL;
CREATE INDEX IF NOT EXISTS devices_subscription ON subscription_devices(subscription_id);
-- The VPS peer adapter will consume these events; a database change alone is not VPN revocation.
CREATE TABLE IF NOT EXISTS vpn_access_outbox (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  device_id uuid NOT NULL REFERENCES subscription_devices(id),
  operation text NOT NULL CHECK (operation IN ('provision','revoke')),
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  applied_at timestamptz,
  UNIQUE (device_id,operation)
);
COMMIT;
