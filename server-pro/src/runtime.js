// Public readiness reports only success/failure, never database identity or errors.
export const readinessSql = "SELECT to_regclass('accounts') IS NOT NULL AND to_regclass('sessions') IS NOT NULL AND to_regclass('vpn_entitlements') IS NOT NULL AND to_regclass('vpn_eligible_requests') IS NOT NULL AND to_regclass('vpn_managed_peers') IS NOT NULL AND to_regclass('vpn_access_devices') IS NOT NULL AND to_regclass('vpn_promotions') IS NOT NULL AND to_regclass('vpn_orders') IS NOT NULL AND to_regclass('vpn_prices') IS NOT NULL AND to_regclass('vpn_subscription_events') IS NOT NULL AND to_regclass('vpn_catalog_migrations') IS NOT NULL AND EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid=to_regclass('vpn_subscriptions') AND attname='lifetime' AND NOT attisdropped) AND EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid=to_regclass('vpn_access_keys') AND attname='key_version' AND NOT attisdropped) AND to_regclass('vpn_device_invitations') IS NOT NULL AND EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid=to_regclass('vpn_access_devices') AND attname='recipient_account_id' AND NOT attisdropped) AS ready";
export async function databaseReady(pool){
  try{
    const {rows:[row]}=await pool.query(readinessSql);
    return row?.ready===true;
  }catch{return false;}
}
export function transientDatabaseError(error){
  const code=typeof error?.code==='string'?error.code:'';
  return /^08[0-9A-Z]{3}$/.test(code)||['57P01','57P02','57P03','53300','57014','55P03','ECONNREFUSED','ECONNRESET','ETIMEDOUT','EPIPE','ENETUNREACH','EHOSTUNREACH'].includes(code)||
    ['timeout exceeded when trying to connect','Connection terminated due to connection timeout','Connection terminated unexpectedly'].includes(error?.message);
}
export function runtimeSettings(env=process.env){
  const port=Number(env.PORT||8080),host=env.HOST||'127.0.0.1';
  if(!Number.isInteger(port)||port<1||port>65535)throw new Error('Invalid PORT');
  if(env.NODE_ENV==='production'&&!/^[a-fA-F0-9]{64}$/.test(env.MFA_ENCRYPTION_KEY||''))throw new Error('Production MFA encryption key required');
  if(!env.DATABASE_URL)throw new Error('Database configuration required');
  return {port,host};
}
