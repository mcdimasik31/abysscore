// Called within the existing administrator transaction, holding the target account row lock.
export async function prepareSubscription(client,accountId,action,planCode,days){
 const {rows:[current]}=await client.query(
  'SELECT s.plan_code,s.expires_at,p.key_limit,(s.expires_at>now() AND p.enabled) AS active FROM vpn_subscriptions s JOIN vpn_plans p ON p.code=s.plan_code WHERE s.account_id=$1 FOR UPDATE OF s',[accountId]);
 if(action==='cancel_subscription'){
  if(!current)return {error:'subscription_not_found'};
  return {kind:'cancel',current};
 }
 const {rows:[plan]}=await client.query("SELECT code,key_limit FROM vpn_plans WHERE code=$1 AND enabled AND code IN ('standard','medium','family') FOR SHARE",[planCode]);
 if(!plan)return {error:'plan_unavailable'};
 if(current?.active&&plan.key_limit<current.key_limit)return {error:'active_downgrade'};
 const {rows:[count]}=await client.query('SELECT count(*)::int AS n FROM vpn_access_devices WHERE account_id=$1',[accountId]);
 if(count.n>plan.key_limit)return {error:'limit_below_usage'};
 const {rows:[expiry]}=await client.query("SELECT GREATEST(now(),COALESCE($1::timestamptz,now()))+($2::int*interval '1 day') AS expires_at, now()+interval '730 days' AS maximum",[current?.active?current.expires_at:null,days]);
 if(expiry.expires_at>expiry.maximum)return {error:'subscription_term_limit'};
 return {kind:current?.active?(current.plan_code===planCode?'renew':'upgrade'):'grant',current,planCode,days,expiresAt:expiry.expires_at};
}
export async function applySubscription(client,accountId,actorId,change,source='admin'){
 const {kind,current,planCode,days,expiresAt}=change;
 if(kind==='cancel'){
  await client.query('DELETE FROM vpn_subscriptions WHERE account_id=$1',[accountId]);
  // Explicit cancellation is permanent for existing managed peers, even if a new term is granted before the agent polls.
  await client.query('UPDATE vpn_managed_peers SET revoked=true,confirmed_state=NULL,confirmed_at=NULL WHERE request_id IN (SELECT id FROM vpn_enrollment_requests WHERE account_id=$1) AND NOT revoked',[accountId]);
 }else{
  await client.query('INSERT INTO vpn_subscriptions(account_id,plan_code,expires_at,granted_by) VALUES($1,$2,$3,$4) ON CONFLICT(account_id) DO UPDATE SET plan_code=EXCLUDED.plan_code,expires_at=EXCLUDED.expires_at,granted_at=now(),granted_by=EXCLUDED.granted_by',[accountId,planCode,expiresAt,actorId]);
 }
 await client.query('INSERT INTO vpn_subscription_events(account_id,kind,previous_plan,plan_code,previous_expires_at,expires_at,added_days,source) VALUES($1,$2,$3,$4,$5,$6,$7,$8)',[accountId,kind,current?.plan_code??null,planCode??null,current?.expires_at??null,expiresAt??null,days??null,source]);
 return {kind,planCode:planCode??null,days:days??null,expiresAt:expiresAt??null};
}
