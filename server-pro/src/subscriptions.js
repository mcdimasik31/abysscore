// Called within the existing administrator transaction, holding the target account row lock.
export async function prepareSubscription(client,accountId,action,planCode,days,{allowLegacy=false,legacyDeviceLimit=null,lifetime=false}={}){
 const {rows:[current]}=await client.query(
  "SELECT s.plan_code,s.expires_at,s.lifetime,s.legacy_device_limit,CASE WHEN s.plan_code='family' THEN GREATEST(p.key_limit,COALESCE(s.legacy_device_limit,0)) ELSE p.key_limit END AS key_limit,((s.lifetime OR s.expires_at>now()) AND p.enabled) AS active FROM vpn_subscriptions s JOIN vpn_plans p ON p.code=s.plan_code WHERE s.account_id=$1 FOR UPDATE OF s",[accountId]);
 if(action==='cancel_subscription'){
  if(!current)return {error:'subscription_not_found'};
  return {kind:'cancel',current};
 }
 if(lifetime ? days!==undefined : (!Number.isInteger(days)||days<1||days>366))return {error:'invalid_subscription_term'};
 if(lifetime&&(allowLegacy||!['standard','family'].includes(planCode)))return {error:'plan_unavailable'};
 if(current?.lifetime&&!lifetime)return {error:'lifetime_subscription_active'};
 if(!allowLegacy&&!['standard','family'].includes(planCode))return {error:'plan_unavailable'};
 const {rows:[plan]}=await client.query("SELECT code,key_limit FROM vpn_plans WHERE code=$1 AND enabled AND code IN ('standard','medium','family') FOR SHARE",[planCode]);
 if(!plan)return {error:'plan_unavailable'};
 const legacy=planCode==='family'?Math.max(allowLegacy?legacyDeviceLimit??0:0,current?.active&&current.plan_code==='family'?current.legacy_device_limit??0:0):0;
 const limit=Math.max(plan.key_limit,legacy);
 if(current?.active&&limit<current.key_limit)return {error:'active_downgrade'};
 const {rows:[count]}=await client.query('SELECT count(*)::int AS n FROM vpn_access_devices WHERE account_id=$1',[accountId]);
 if(count.n>limit)return {error:'limit_below_usage'};
 if(lifetime){
  // Do not invalidate an outstanding payment quote by granting lifetime underneath it.
  const pending=await client.query("SELECT 1 FROM vpn_orders WHERE account_id=$1 AND status='pending' AND expires_at>now() LIMIT 1",[accountId]);
  if(pending.rowCount)return {error:'pending_order_exists'};
  if(current?.lifetime&&current.plan_code===planCode)return {error:'lifetime_subscription_active'};
  return {kind:current?.active?(current.plan_code===planCode?'renew':'upgrade'):'grant',current,planCode,days:null,expiresAt:null,lifetime:true,legacyDeviceLimit:legacy||null};
 }
 const {rows:[expiry]}=await client.query("SELECT GREATEST(now(),COALESCE($1::timestamptz,now()))+($2::int*interval '1 day') AS expires_at, now()+interval '730 days' AS maximum",[current?.active?current.expires_at:null,days]);
 if(expiry.expires_at>expiry.maximum)return {error:'subscription_term_limit'};
 return {kind:current?.active?(current.plan_code===planCode?'renew':'upgrade'):'grant',current,planCode,days,expiresAt:expiry.expires_at,lifetime:false,legacyDeviceLimit:legacy||null};
}
export async function applySubscription(client,accountId,actorId,change,source='admin'){
 const {kind,current,planCode,days,expiresAt,legacyDeviceLimit,lifetime=false}=change;
 if(lifetime&&(source!=='admin'||!actorId))throw new Error('Lifetime grant requires an administrator');
 if(kind==='cancel'){
  await client.query('DELETE FROM vpn_subscriptions WHERE account_id=$1',[accountId]);
  await client.query('UPDATE vpn_device_invitations SET revoked_at=now() WHERE owner_account_id=$1 AND consumed_at IS NULL AND revoked_at IS NULL',[accountId]);
  // Explicit cancellation is permanent for existing managed peers, even if a new term is granted before the agent polls.
  await client.query('UPDATE vpn_managed_peers SET revoked=true,confirmed_state=NULL,confirmed_at=NULL WHERE request_id IN (SELECT id FROM vpn_enrollment_requests WHERE account_id=$1) AND NOT revoked',[accountId]);
 }else{
  await client.query('INSERT INTO vpn_subscriptions(account_id,plan_code,expires_at,granted_by,legacy_device_limit,lifetime) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(account_id) DO UPDATE SET plan_code=EXCLUDED.plan_code,expires_at=EXCLUDED.expires_at,granted_at=now(),granted_by=EXCLUDED.granted_by,legacy_device_limit=EXCLUDED.legacy_device_limit,lifetime=EXCLUDED.lifetime',[accountId,planCode,expiresAt,actorId,legacyDeviceLimit??null,lifetime]);
 }
 await client.query('INSERT INTO vpn_subscription_events(account_id,kind,previous_plan,plan_code,previous_expires_at,expires_at,added_days,source,previous_lifetime,lifetime) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)',[accountId,kind,current?.plan_code??null,planCode??null,current?.expires_at??null,expiresAt??null,days??null,source,current?.lifetime===true,lifetime]);
 return {kind,planCode:planCode??null,days:days??null,expiresAt:expiresAt??null,lifetime};
}
