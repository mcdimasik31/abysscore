CREATE UNIQUE INDEX IF NOT EXISTS vpn_access_device_account_unique ON vpn_access_devices(id,account_id);
ALTER TABLE vpn_enrollment_requests ADD COLUMN IF NOT EXISTS access_device_id uuid;
DO $$ BEGIN
 IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname='vpn_request_access_device_fk' AND conrelid='vpn_enrollment_requests'::regclass) THEN
 ALTER TABLE vpn_enrollment_requests ADD CONSTRAINT vpn_request_access_device_fk
 FOREIGN KEY(access_device_id,account_id) REFERENCES vpn_access_devices(id,account_id) ON DELETE CASCADE;
 END IF;
END $$;
CREATE UNIQUE INDEX IF NOT EXISTS vpn_one_request_per_device ON vpn_enrollment_requests(access_device_id) WHERE access_device_id IS NOT NULL;
CREATE OR REPLACE VIEW vpn_eligible_requests AS
 SELECT ranked.id FROM (
 SELECT r.id,e.effective_limit,row_number() OVER(PARTITION BY r.account_id ORDER BY r.created_at,r.id) AS position
 FROM vpn_enrollment_requests r JOIN vpn_entitlements e ON e.account_id=r.account_id
 JOIN accounts a ON a.id=r.account_id WHERE NOT a.disabled AND r.access_device_id IS NULL AND e.plan_code IN ('pro','premium')
 ) ranked WHERE ranked.position<=ranked.effective_limit
 UNION ALL
 SELECT r.id FROM vpn_enrollment_requests r JOIN (
 SELECT d.id,d.account_id,e.effective_limit,row_number() OVER(PARTITION BY d.account_id ORDER BY d.created_at,d.id) AS position
 FROM vpn_access_devices d JOIN vpn_entitlements e ON e.account_id=d.account_id
 JOIN accounts a ON a.id=d.account_id WHERE NOT a.disabled AND e.plan_code IN ('standard','medium','family')
 ) d ON d.id=r.access_device_id AND d.account_id=r.account_id WHERE d.position<=d.effective_limit;
