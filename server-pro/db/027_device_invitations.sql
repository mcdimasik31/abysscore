-- The old account_id remains the subscription sponsor and VPN reservation owner.
-- Existing anonymous device tokens are preserved; their actual recipient is unknown.
ALTER TABLE vpn_access_devices ADD COLUMN IF NOT EXISTS recipient_account_id uuid REFERENCES accounts(id) ON DELETE CASCADE;
CREATE INDEX IF NOT EXISTS access_devices_recipient_idx ON vpn_access_devices(recipient_account_id);
CREATE TABLE IF NOT EXISTS vpn_device_invitations (
 id uuid PRIMARY KEY,
 owner_account_id uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
 key_hash text NOT NULL UNIQUE CHECK(key_hash ~ '^[0-9a-f]{64}$'),
 created_at timestamptz NOT NULL DEFAULT now(),
 expires_at timestamptz NOT NULL,
 consumed_at timestamptz,
 consumed_by uuid REFERENCES accounts(id) ON DELETE SET NULL,
 revoked_at timestamptz,
 CHECK(expires_at>created_at),
 CHECK(consumed_at IS NULL OR revoked_at IS NULL),
 CHECK(consumed_by IS NULL OR consumed_at IS NOT NULL)
);
CREATE UNIQUE INDEX IF NOT EXISTS one_open_device_invitation ON vpn_device_invitations(owner_account_id)
 WHERE consumed_at IS NULL AND revoked_at IS NULL;
ALTER TABLE vpn_access_devices ADD COLUMN IF NOT EXISTS invitation_id uuid REFERENCES vpn_device_invitations(id) ON DELETE SET NULL;
CREATE UNIQUE INDEX IF NOT EXISTS one_device_per_invitation ON vpn_access_devices(invitation_id) WHERE invitation_id IS NOT NULL;
-- The existing VPN eligibility view is rebuilt after the repeatable migrations.
CREATE OR REPLACE VIEW vpn_eligible_requests AS
 SELECT ranked.id FROM (
 SELECT r.id,e.effective_limit,row_number() OVER(PARTITION BY r.account_id ORDER BY r.created_at,r.id) AS position
 FROM vpn_enrollment_requests r JOIN vpn_entitlements e ON e.account_id=r.account_id
 JOIN accounts a ON a.id=r.account_id WHERE NOT a.disabled AND r.access_device_id IS NULL AND e.plan_code IN ('pro','premium')
 ) ranked WHERE ranked.position<=ranked.effective_limit
 UNION ALL
 SELECT r.id FROM vpn_enrollment_requests r JOIN (
 SELECT d.id,d.account_id,d.recipient_account_id,e.effective_limit,row_number() OVER(PARTITION BY d.account_id ORDER BY d.created_at,d.id) AS position
 FROM vpn_access_devices d JOIN vpn_entitlements e ON e.account_id=d.account_id
 JOIN accounts a ON a.id=d.account_id WHERE NOT a.disabled AND e.plan_code IN ('standard','medium','family')
 ) d ON d.id=r.access_device_id AND d.account_id=r.account_id WHERE d.position<=d.effective_limit AND (d.recipient_account_id IS NULL OR EXISTS (SELECT 1 FROM accounts recipient WHERE recipient.id=d.recipient_account_id AND NOT recipient.disabled));

-- A recipient deletion cascades to the device and request; mark the peer before that cascade.
CREATE OR REPLACE FUNCTION revoke_removed_access_device() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 UPDATE vpn_managed_peers SET revoked=true,confirmed_state=NULL,confirmed_at=NULL
 WHERE NOT revoked AND request_id IN (SELECT id FROM vpn_enrollment_requests WHERE access_device_id=OLD.id);
 RETURN OLD;
END $$;
DROP TRIGGER IF EXISTS revoke_removed_access_device_trigger ON vpn_access_devices;
CREATE TRIGGER revoke_removed_access_device_trigger BEFORE DELETE ON vpn_access_devices
 FOR EACH ROW EXECUTE FUNCTION revoke_removed_access_device();
