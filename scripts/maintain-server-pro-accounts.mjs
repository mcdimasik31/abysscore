// Operator-only maintenance, executed over SSH inside the existing API container.
// No HTTP route, password reset, MFA reset, migration or VPN shell commands.
import {createHash,createHmac} from 'node:crypto';
import {pathToFileURL} from 'node:url';

const fail=code=>{throw new Error(code);};
export function options(input){
 const {removeUser,adminUser,familyDays,apply=false,expected}=input??{};
 const valid=x=>typeof x==='string'&&/^[a-z0-9_]{3,32}$/.test(x);
 if(!valid(removeUser)||!valid(adminUser)||removeUser===adminUser||familyDays!==7||typeof apply!=='boolean')fail('invalid_options');
 if(apply&&(!expected||typeof expected.adminId!=='string'))fail('checked_identity_required');
 return {removeUser,adminUser,familyDays,apply,expected};
}
export function operationId(o,id){
 return 'operator-account-transition-v1:'+createHash('sha256').update(JSON.stringify([o.removeUser,o.adminUser,o.familyDays,id])).digest('hex');
}

export async function maintain(pool,input,{prepareSubscription,applySubscription,passwordOnly,emailSecret}){
 const o=options(input),db=await pool.connect();
 try{
  await db.query('BEGIN');
  await db.query("SET LOCAL lock_timeout='5s'");
  await db.query("SET LOCAL statement_timeout='15s'");
  if(o.apply)await db.query('SELECT pg_advisory_xact_lock(87956008)');
  const {rows}=await db.query(
   'SELECT id,username,role,disabled,email,email_verified_at,(mfa_secret IS NOT NULL) AS mfa_enabled FROM accounts WHERE username=ANY($1::text[]) ORDER BY id'+(o.apply?' FOR UPDATE':''),
   [[o.removeUser,o.adminUser]]);
  const old=rows.find(x=>x.username===o.removeUser),target=rows.find(x=>x.username===o.adminUser);
  if(!target||target.disabled||!target.email_verified_at)fail('active_verified_admin_account_required');
  if(!passwordOnly&&!target.mfa_enabled)fail('current_policy_requires_admin_mfa');
  if(o.apply&&(target.id!==o.expected.adminId||(old?.id??null)!==o.expected.removeId))fail('account_identity_changed');
  const op=operationId(o,target.id);
  const marker=await db.query("SELECT details FROM admin_audit WHERE target_id=$1 AND action='bootstrap' AND details->>'operatorMaintenance'=$2",[target.id,op]);
  if(marker.rowCount){
   if(old||target.role!=='superadmin')fail('completed_operation_state_changed');
   const {rows:[entitlement]}=await db.query('SELECT plan_code,effective_limit,expires_at FROM vpn_entitlements WHERE account_id=$1',[target.id]);
   await db.query('ROLLBACK');
   return {status:'already_applied',administrator:o.adminUser,role:target.role,removedAccountAbsent:true,entitlement};
  }
  const {rows:[plan]}=await db.query("SELECT key_limit FROM vpn_plans WHERE code='family' AND enabled");
  if(plan?.key_limit!==10)fail('catalog_027_required');
  // Also checks that the invitation schema is installed, without modifying it.
  await db.query('SELECT recipient_account_id,invitation_id FROM vpn_access_devices LIMIT 0');
  await db.query('SELECT owner_account_id,consumed_by FROM vpn_device_invitations LIMIT 0');
  const {rows:[sub]}=await db.query('SELECT lifetime,(lifetime OR expires_at>now()) AS active FROM vpn_subscriptions WHERE account_id=$1',[target.id]);
  if(sub?.active)fail('existing_active_subscription_preserved');
  const change=await prepareSubscription(db,target.id,'grant_subscription','family',7);
  if(change.error)fail(change.error);
  const counts={};
  if(old){
   const {rows:[job]}=await db.query("SELECT count(*)::int AS n FROM server_backup_jobs WHERE actor_id=$1 AND status IN ('pending','running')",[old.id]);
   if(job.n)fail('removed_account_has_active_operation');
   for(const [name,sql] of Object.entries({
    sessions:'SELECT count(*)::int AS n FROM sessions WHERE account_id=$1',
    devices:'SELECT count(*)::int AS n FROM vpn_access_devices WHERE account_id=$1 OR recipient_account_id=$1',
    requests:'SELECT count(*)::int AS n FROM vpn_enrollment_requests WHERE account_id=$1 OR access_device_id IN (SELECT id FROM vpn_access_devices WHERE recipient_account_id=$1)',
    orders:'SELECT count(*)::int AS n FROM vpn_orders WHERE account_id=$1'
   })){counts[name]=(await db.query(sql,[old.id])).rows[0].n;}
  }
  const checked={
   status:'ready',removeAccount:old?o.removeUser:null,administrator:o.adminUser,
   role:'superadmin',familyDays:7,deviceLimit:10,passwordOnly:!!passwordOnly,
   mfaAlreadyEnabled:target.mfa_enabled,identity:{removeId:old?.id??null,adminId:target.id},relatedCounts:counts
  };
  if(!o.apply){await db.query('ROLLBACK');return checked;}
  let revoked=0;
  if(old){
   // Keep revocation tombstones: the node must remove peers before any address reuse.
   revoked=(await db.query(
    'UPDATE vpn_managed_peers SET revoked=true,confirmed_state=NULL,confirmed_at=NULL WHERE NOT revoked AND request_id IN (SELECT id FROM vpn_enrollment_requests WHERE account_id=$1 OR access_device_id IN (SELECT id FROM vpn_access_devices WHERE recipient_account_id=$1))',[old.id])).rowCount;
   // References outside account FK cascades are handled explicitly.
   await db.query('DELETE FROM vpn_orders WHERE account_id=$1',[old.id]);
   await db.query('DELETE FROM admin_audit WHERE actor_id=$1 OR target_id=$1',[old.id]);
   await db.query('DELETE FROM server_backup_jobs WHERE actor_id=$1',[old.id]);
   await db.query('UPDATE vpn_subscriptions SET granted_by=NULL WHERE granted_by=$1',[old.id]);
   await db.query('DELETE FROM email_registration_pending WHERE username=$1 OR email=$2',[old.username,old.email]);
   if(old.email&&emailSecret){
    const hash=createHmac('sha256',emailSecret).update('limit:email:'+old.email).digest('hex');
    await db.query('DELETE FROM email_registration_limits WHERE identity_hash=$1',[hash]);
   }
   await db.query('DELETE FROM accounts WHERE id=$1 AND username=$2',[old.id,old.username]);
   const {rows:[remaining]}=await db.query('SELECT count(*)::int AS n FROM accounts WHERE id=$1 OR username=$2',[old.id,old.username]);
   if(remaining.n)fail('account_deletion_not_confirmed');
  }else{
   await db.query('DELETE FROM email_registration_pending WHERE username=$1',[o.removeUser]);
  }
  await db.query("UPDATE accounts SET role='superadmin' WHERE id=$1",[target.id]);
  // Existing sessions and pending MFA setup cannot carry over the privilege change.
  await db.query('DELETE FROM sessions WHERE account_id=$1',[target.id]);
  const details=await applySubscription(db,target.id,target.id,change,'admin');
  await db.query("INSERT INTO admin_audit(actor_id,target_id,action,reason,details) VALUES(NULL,$1,'grant_subscription','Operator: seven-day FAMILY test', $2)",[target.id,JSON.stringify({...details,operator:true})]);
  await db.query("INSERT INTO admin_audit(actor_id,target_id,action,reason,details) VALUES(NULL,$1,'bootstrap','Operator: account ownership transition',$2)",[target.id,JSON.stringify({operatorMaintenance:op,removedAccount:!!old,revokedPeers:revoked,mfaChanged:false,passwordChanged:false})]);
  const {rows:[entitlement]}=await db.query('SELECT plan_code,effective_limit,expires_at FROM vpn_entitlements WHERE account_id=$1',[target.id]);
  if(entitlement?.plan_code!=='family'||entitlement.effective_limit!==10)fail('grant_not_confirmed');
  await db.query('COMMIT');
  return {status:'installed',removedAccountAbsent:true,administrator:o.adminUser,role:'superadmin',familyDays:7,deviceLimit:10,expiresAt:entitlement.expires_at,requiresLogin:true,revokedPeers:revoked,mfaChanged:false,passwordChanged:false};
 }catch(error){try{await db.query('ROLLBACK');}catch{}throw error;}finally{db.release();}
}

if(process.env.ABYSSCORE_ACCOUNT_MAINTENANCE_RUN==='true'){
 let pool;
 try{
  const root=process.cwd();
  const {createPool}=await import(pathToFileURL(root+'/src/db.js'));
  const {prepareSubscription,applySubscription}=await import(pathToFileURL(root+'/src/subscriptions.js'));
  const {passwordOnlyMode}=await import(pathToFileURL(root+'/src/auth-policy.js'));
  pool=createPool();
  const result=await maintain(pool,JSON.parse(process.env.ABYSSCORE_ACCOUNT_MAINTENANCE_OPTIONS||'null'),{
   prepareSubscription,applySubscription,passwordOnly:passwordOnlyMode(),emailSecret:process.env.EMAIL_CODE_SECRET
  });
  console.log(JSON.stringify(result));
 }catch(error){
  // Never print PostgreSQL error detail, rows, credentials or email addresses.
  const allowed=/^[a-z][a-z0-9_]{2,80}$/;
  console.error(JSON.stringify({status:'failed',reason:allowed.test(error.message)?error.message:'database_operation_failed'}));process.exitCode=1;
 }finally{if(pool)await pool.end();}
}
