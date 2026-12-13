-- Supports targeted reservation queues, oldest-first entitlement ranking and bounded history reads.
CREATE INDEX IF NOT EXISTS vpn_requests_server_queue_idx ON vpn_enrollment_requests(server_id,created_at,id);
CREATE INDEX IF NOT EXISTS vpn_requests_legacy_rank_idx ON vpn_enrollment_requests(account_id,created_at,id) WHERE access_device_id IS NULL;
CREATE INDEX IF NOT EXISTS vpn_orders_account_recent_idx ON vpn_orders(account_id,created_at DESC,id);
CREATE INDEX IF NOT EXISTS vpn_peers_pending_revocations_idx ON vpn_managed_peers(server_id) WHERE (revoked OR request_id IS NULL) AND confirmed_state IS DISTINCT FROM 'absent';
