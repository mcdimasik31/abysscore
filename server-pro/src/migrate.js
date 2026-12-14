import { readFile } from 'node:fs/promises';
import { createPool } from './db.js';
const pool = createPool();
const client = await pool.connect();
try {
  await client.query('BEGIN');
  await client.query('SELECT pg_advisory_xact_lock(87956004)');
  await client.query(await readFile(new URL('../db/001_accounts.sql', import.meta.url), 'utf8'));
  await client.query(await readFile(new URL('../db/002_account_security.sql', import.meta.url), 'utf8'));
  await client.query(await readFile(new URL('../db/003_mfa.sql', import.meta.url), 'utf8'));
  await client.query(await readFile(new URL('../db/004_vpn_catalog.sql', import.meta.url), 'utf8'));
  await client.query(await readFile(new URL('../db/005_vpn_nodes.sql', import.meta.url), 'utf8'));
  await client.query(await readFile(new URL('../db/006_managed_peers.sql', import.meta.url), 'utf8'));
  await client.query(await readFile(new URL('../db/007_connection_parameters.sql', import.meta.url), 'utf8'));
  await client.query(await readFile(new URL('../db/008_admin.sql', import.meta.url), 'utf8'));
  await client.query(await readFile(new URL('../db/009_admin_nodes.sql', import.meta.url), 'utf8'));
  await client.query(await readFile(new URL('../db/010_vpn_limits.sql', import.meta.url), 'utf8'));
  await client.query(await readFile(new URL('../db/011_subscription_plans.sql', import.meta.url), 'utf8'));
  await client.query(await readFile(new URL('../db/012_access_keys.sql', import.meta.url), 'utf8'));
  await client.query(await readFile(new URL('../db/013_device_vpn.sql', import.meta.url), 'utf8'));
  await client.query(await readFile(new URL('../db/014_subscription_history.sql', import.meta.url), 'utf8'));
  await client.query(await readFile(new URL('../db/015_promotions.sql', import.meta.url), 'utf8'));
  await client.query(await readFile(new URL('../db/016_orders.sql', import.meta.url), 'utf8'));
  await client.query(await readFile(new URL('../db/017_node_security.sql', import.meta.url), 'utf8'));
  await client.query(await readFile(new URL('../db/018_query_indexes.sql', import.meta.url), 'utf8'));
  await client.query(await readFile(new URL('../db/019_server_backup_jobs.sql', import.meta.url), 'utf8'));
  await client.query(await readFile(new URL('../db/020_vpn_traffic.sql', import.meta.url), 'utf8'));
  await client.query(await readFile(new URL('../db/021_server_control.sql', import.meta.url), 'utf8'));
  await client.query(await readFile(new URL('../db/022_server_alerts.sql', import.meta.url), 'utf8'));
  await client.query(await readFile(new URL('../db/023_email_verification.sql', import.meta.url), 'utf8'));
  await client.query(await readFile(new URL('../db/024_subscription_catalog.sql', import.meta.url), 'utf8'));
  await client.query(await readFile(new URL('../db/025_lifetime_subscriptions.sql', import.meta.url), 'utf8'));
  await client.query(await readFile(new URL('../db/026_access_key_format.sql', import.meta.url), 'utf8'));
  await client.query(await readFile(new URL('../db/027_device_invitations.sql', import.meta.url), 'utf8'));
  await client.query(await readFile(new URL('../db/028_awg_profiles.sql', import.meta.url), 'utf8'));
  await client.query('COMMIT');
} catch (error) {
  await client.query('ROLLBACK');
  throw error;
} finally {
  client.release();
  await pool.end();
}
