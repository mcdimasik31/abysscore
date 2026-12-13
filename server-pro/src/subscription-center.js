// Read-only screen snapshot: one database statement, one HTTP response.
// No credentials, payment references, or other accounts' rows are returned.
export async function subscriptionCenter(pool,accountId){
 const {rows:[row]}=await pool.query(
  "SELECT jsonb_build_object('subscription',jsonb_build_object('planCode',e.plan_code,'expiresAt',e.expires_at,'lifetime',e.plan_code<>'none' AND e.expires_at IS NULL,'effectiveLimit',e.effective_limit,'accountLimit',e.effective_limit,'used',(SELECT count(*)::int FROM vpn_access_devices d WHERE d.account_id=a.id),'daysRemaining',CASE WHEN e.plan_code<>'none' AND e.expires_at IS NULL THEN NULL ELSE COALESCE(GREATEST(0,ceil(extract(epoch FROM(e.expires_at-now()))/86400))::int,0) END), "+
  "'plans',COALESCE((SELECT jsonb_agg(jsonb_build_object('code',p.code,'title',p.title,'keyLimit',p.key_limit,'priceMinor',p.price_minor,'currency',p.currency) ORDER BY p.key_limit,p.code) FROM vpn_plans p WHERE p.enabled AND p.code IN ('standard','family')),'[]'::jsonb), "+
  "'prices',COALESCE((SELECT jsonb_agg(jsonb_build_object('planCode',p.plan_code,'days',p.days,'amountMinor',p.amount_minor,'currency',p.currency) ORDER BY v.key_limit,p.days) FROM vpn_prices p JOIN vpn_plans v ON v.code=p.plan_code WHERE p.enabled AND v.enabled AND v.code IN ('standard','family') AND p.days IN (7,14,30,60,90,180,360)),'[]'::jsonb), "+
  "'events',COALESCE((SELECT jsonb_agg(jsonb_build_object('id',x.id::text,'kind',x.kind,'previousPlan',x.previous_plan,'planCode',x.plan_code,'previousExpiresAt',x.previous_expires_at,'expiresAt',x.expires_at,'addedDays',x.added_days,'previousLifetime',x.previous_lifetime,'lifetime',x.lifetime,'source',x.source,'createdAt',x.created_at) ORDER BY x.id DESC) FROM (SELECT * FROM vpn_subscription_events WHERE account_id=a.id ORDER BY id DESC LIMIT 50) x),'[]'::jsonb), "+
  "'orders',COALESCE((SELECT jsonb_agg(jsonb_build_object('id',o.id,'planCode',o.plan_code,'days',o.days,'amountMinor',o.amount_minor,'currency',o.currency,'status',CASE WHEN o.status='pending' AND o.expires_at<=now() THEN 'expired' ELSE o.status END,'createdAt',o.created_at,'expiresAt',o.expires_at,'confirmedAt',o.confirmed_at) ORDER BY o.created_at DESC,o.id) FROM (SELECT id,plan_code,days,amount_minor,currency,status,created_at,expires_at,confirmed_at FROM vpn_orders WHERE account_id=a.id ORDER BY created_at DESC,id LIMIT 50) o),'[]'::jsonb)) AS center "+
  "FROM accounts a JOIN vpn_entitlements e ON e.account_id=a.id WHERE a.id=$1 AND NOT a.disabled",
  [accountId]);
 return row?.center??null;
}
