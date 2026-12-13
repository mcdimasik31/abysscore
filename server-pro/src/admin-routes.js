import {registerAlertRoutes} from './admin-alert-routes.js';
import {registerTrafficRoutes} from './admin-traffic-routes.js';
import {registerBackupRoutes} from './admin-backup-routes.js';
import { hashToken, validPassword, verifyPassword } from './security.js';
import {readHostHistory} from './host-metrics.js';
import { infrastructureSnapshot } from './infrastructure-status.js';
import { registerAdminNodeRoutes } from './admin-node-routes.js';
import { prepareSubscription,applySubscription } from './subscriptions.js';
import { registerAdminPromoRoutes } from './promo-routes.js';
import { registerAdminOrderRoutes } from './order-routes.js';

const privileged=role=>role==='admin'||role==='superadmin';
const uuid={type:'string',pattern:'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'};
const limited={rateLimit:{max:10,timeWindow:'1 minute'}};
const adminLock=87956008;
export function canManage(actor,target,action,passwordOnly=false) {
  if(!actor||!target||actor.id===target.id||!privileged(actor.role)||target.role==='superadmin')return false;
  if(actor.role==='admin'&&target.role!=='user')return false;
  if(action==='grant_admin')return actor.role==='superadmin'&&target.role==='user'&&!target.disabled&&(passwordOnly||!!target.mfa_secret);
  if(action==='remove_admin')return actor.role==='superadmin'&&target.role==='admin';
  if(['set_vpn_limit','grant_subscription','cancel_subscription'].includes(action))return actor.role==='superadmin';
  return ['block','unblock','revoke_sessions','revoke_vpn_key'].includes(action);
}

export function registerAdminRoutes(app,pool,{authenticate,passwordWork,factor,securityJournal,proxyEnabled=false,passwordOnly=false}){
  async function requireAdmin(request,reply){
    await authenticate(request,reply);
    if(reply.sent)return;
    if(!privileged(request.account?.role))return reply.code(403).send({error:'admin_forbidden'});
    if(!passwordOnly&&!request.account.mfa_enabled)return reply.code(403).send({error:'admin_mfa_required'});
  }

  registerAlertRoutes(app,pool,{requireAdmin});
  registerTrafficRoutes(app,pool,{requireAdmin});
  registerBackupRoutes(app,pool,{requireAdmin,passwordWork,factor});
  registerAdminNodeRoutes(app,pool,{requireAdmin,passwordWork,factor,passwordOnly});
  registerAdminPromoRoutes(app,pool,{requireAdmin,passwordWork,factor,passwordOnly});
  registerAdminOrderRoutes(app,pool,{requireAdmin,passwordWork,factor,passwordOnly});

  app.get('/v1/admin/security',{preHandler:requireAdmin},async(request,reply)=>{
    if(request.account.role!=='superadmin')return reply.code(403).send({error:'admin_forbidden'});
    return securityJournal.snapshot();
  });

  app.get('/v1/admin/infrastructure',{preHandler:requireAdmin,config:{rateLimit:{max:10,timeWindow:'1 minute'}}},async(request,reply)=>{
    if(request.account.role!=='superadmin')return reply.code(403).send({error:'admin_forbidden'});
    return infrastructureSnapshot(pool,proxyEnabled);
  });

  app.get('/v1/admin/infrastructure/history',{preHandler:requireAdmin,config:limited,schema:{querystring:{type:'object',additionalProperties:false,properties:{range:{type:'string',enum:['24h','7d','30d']}}}}},async(request,reply)=>{
    if(request.account.role!=='superadmin')return reply.code(403).send({error:'admin_forbidden'});
    return readHostHistory(request.query.range||'24h');
  });

  app.get('/v1/admin/overview',{preHandler:requireAdmin},async()=>{
    const {rows:[row]}=await pool.query("SELECT (SELECT count(*)::int FROM accounts) AS accounts,(SELECT count(*)::int FROM accounts WHERE disabled) AS blocked,(SELECT count(*)::int FROM sessions WHERE access_expires_at>now() AND refresh_expires_at>now()) AS sessions,(SELECT count(*)::int FROM vpn_servers WHERE enabled) AS servers,(SELECT count(*)::int FROM vpn_servers WHERE enabled AND health='online' AND health_checked_at>now()-interval '2 minutes') AS online,(SELECT count(*)::int FROM vpn_enrollment_requests) AS requests,(SELECT count(*)::int FROM vpn_managed_peers WHERE NOT revoked AND request_id IS NOT NULL AND confirmed_state='present' AND confirmed_at>now()-interval '2 minutes') AS confirmed");
    return row;
  });

  app.get('/v1/admin/accounts',{preHandler:requireAdmin,schema:{querystring:{
    type:'object',additionalProperties:false,properties:{q:{type:'string',maxLength:32},after:uuid}
  }}},async request=>{
    const q=(request.query.q||'').trim().toLowerCase();
    const after=request.query.after||null;
    const {rows}=await pool.query(
      "SELECT id,username,role,disabled,created_at,vpn_key_limit,(SELECT e.plan_code FROM vpn_entitlements e WHERE e.account_id=accounts.id) AS plan_code,(SELECT e.expires_at FROM vpn_entitlements e WHERE e.account_id=accounts.id) AS subscription_expires_at,(SELECT e.effective_limit FROM vpn_entitlements e WHERE e.account_id=accounts.id) AS device_limit,(SELECT count(*)::int FROM vpn_access_devices d WHERE d.account_id=accounts.id) AS device_count,(SELECT count(*)::int FROM vpn_enrollment_requests r WHERE r.account_id=accounts.id) AS vpn_keys,(mfa_secret IS NOT NULL) AS mfa_enabled FROM accounts WHERE ($1::uuid IS NULL OR id>$1) AND strpos(username,$2)>0 AND ($3::boolean OR role='user' OR id=$4) ORDER BY id LIMIT 51",
      [after,q,request.account.role==='superadmin',request.account.id]);
    const page=rows.slice(0,50);
    return {accounts:page.map(x=>({id:x.id,username:x.username,role:x.role,disabled:x.disabled,createdAt:x.created_at,mfaEnabled:x.mfa_enabled,vpnKeyLimit:x.vpn_key_limit,vpnKeys:x.vpn_keys,planCode:x.plan_code,subscriptionExpiresAt:x.subscription_expires_at,subscriptionLifetime:x.plan_code!=='none'&&x.subscription_expires_at===null,deviceLimit:x.device_limit,deviceCount:x.device_count})),next:rows.length>50?page.at(-1).id:null};
  });

  app.get('/v1/admin/accounts/:id/vpn',{preHandler:requireAdmin,schema:{params:{type:'object',additionalProperties:false,required:['id'],properties:{id:uuid}}}},async(request,reply)=>{
    const {rows:[target]}=await pool.query('SELECT id,role,vpn_key_limit FROM accounts WHERE id=$1',[request.params.id]);
    if(!canManage(request.account,target,'revoke_vpn_key'))return reply.code(403).send({error:'admin_forbidden'});
    const {rows}=await pool.query("SELECT r.id,r.device_name,s.name AS server_name,s.protocol,r.created_at,v.slot,m.revoked,m.confirmed_state,m.confirmed_at FROM vpn_enrollment_requests r JOIN vpn_servers s ON s.id=r.server_id LEFT JOIN vpn_address_reservations v ON v.request_id=r.id LEFT JOIN vpn_managed_peers m ON m.id=r.id WHERE r.account_id=$1 ORDER BY r.created_at,r.id LIMIT 50",[target.id]);
    return {accountId:target.id,limit:target.vpn_key_limit,keys:rows.map(x=>({id:x.id,deviceName:x.device_name,serverName:x.server_name,protocol:x.protocol,createdAt:x.created_at,status:x.revoked?'revoked':x.confirmed_state==='present'&&x.confirmed_at&&Date.now()-new Date(x.confirmed_at).getTime()<120000?'provisioned':x.slot?'reserved':'pending'}))};
  });

  app.get('/v1/admin/audit',{preHandler:requireAdmin},async request=>{
    const {rows}=await pool.query("SELECT id::text,actor_id,target_id,action,reason,details,created_at FROM admin_audit WHERE $1::boolean OR actor_id=$2 ORDER BY id::bigint DESC LIMIT 50",
      [request.account.role==='superadmin',request.account.id]);
    return {events:rows.map(x=>({id:x.id,actorId:x.actor_id,targetId:x.target_id,action:x.action,reason:x.reason,details:x.details,createdAt:x.created_at}))};
  });

  app.post('/v1/admin/accounts/:id/action',{preHandler:requireAdmin,config:limited,schema:{
    params:{type:'object',additionalProperties:false,required:['id'],properties:{id:uuid}},
    body:{type:'object',additionalProperties:false,required:passwordOnly?['action','reason','currentPassword']:['action','reason','currentPassword','otp'],properties:{
      action:{type:'string',enum:['block','unblock','grant_admin','remove_admin','revoke_sessions','revoke_vpn_key','set_vpn_limit','grant_subscription','cancel_subscription']},
      reason:{type:'string',minLength:3,maxLength:240},currentPassword:{type:'string',minLength:1,maxLength:256},
      otp:{type:'string',pattern:'^[0-9]{6}$'},requestId:uuid,limit:{type:'integer',minimum:0,maximum:20},planCode:{type:'string',pattern:'^[a-z0-9_]{1,24}$'},days:{type:'integer',minimum:1,maximum:366},lifetime:{type:'boolean'}
    }}
  }},async(request,reply)=>{
    const actorId=request.account.id,targetId=request.params.id;
    const {action,currentPassword,otp}=request.body,reason=request.body.reason.trim();
    if((action==='revoke_vpn_key')!==(typeof request.body.requestId==='string')||(action==='set_vpn_limit')!==Number.isInteger(request.body.limit))return reply.code(400).send({error:'invalid_request'});
    const {planCode,days,lifetime}=request.body;
    if(action==='grant_subscription'){
      if(typeof planCode!=='string'||(lifetime===true?days!==undefined:!Number.isInteger(days)))return reply.code(400).send({error:'invalid_request'});
    }else if(planCode!==undefined||days!==undefined||lifetime!==undefined)return reply.code(400).send({error:'invalid_request'});
    if(reason.length<3||!validPassword(currentPassword))return reply.code(400).send({error:'invalid_request'});
    const {rows:[initial]}=await pool.query('SELECT password_hash FROM accounts WHERE id=$1 AND NOT disabled',[actorId]);
    if(!initial)return reply.code(401).send({error:'invalid_credentials'});
    const verified=await passwordWork(()=>verifyPassword(initial.password_hash,currentPassword));
    if(verified.saturated)return reply.code(503).send({error:'try_again'});
    if(!verified.value)return reply.code(403).send({error:'invalid_current_password'});
    const client=await pool.connect();
    try{
      await client.query('BEGIN');
      await client.query('SELECT pg_advisory_xact_lock($1)',[adminLock]);
      const {rows}=await client.query('SELECT id,role,disabled,password_hash,mfa_secret FROM accounts WHERE id=ANY($1::uuid[]) ORDER BY id FOR UPDATE',[[actorId,targetId]]);
      const actor=rows.find(x=>x.id===actorId),target=rows.find(x=>x.id===targetId);
      if(!actor||actor.disabled||actor.password_hash!==initial.password_hash){await client.query('ROLLBACK');return reply.code(401).send({error:'invalid_credentials'});}
      const session=await client.query('SELECT id FROM sessions WHERE id=$1 AND account_id=$2 AND access_hash=$3 AND access_expires_at>now() AND refresh_expires_at>now() FOR UPDATE',
        [request.account.session_id,actorId,hashToken(request.headers.authorization.slice(7))]);
      if(!session.rowCount){await client.query('ROLLBACK');return reply.code(401).send({error:'invalid_credentials'});}
      if((!passwordOnly&&!actor.mfa_secret)||!canManage(actor,target,action,passwordOnly)){
        await client.query('ROLLBACK');return reply.code(403).send({error:'admin_forbidden'});
      }
      let details={},subscriptionChange;
      if(['grant_subscription','cancel_subscription'].includes(action)){
        if(target.disabled&&action==='grant_subscription'){await client.query('ROLLBACK');return reply.code(409).send({error:'account_blocked'});}
        subscriptionChange=await prepareSubscription(client,targetId,action,planCode,days,{lifetime:lifetime===true});
        if(subscriptionChange.error){await client.query('ROLLBACK');return reply.code(409).send({error:subscriptionChange.error});}
      }
      if(action==='set_vpn_limit'){
        const {rows:[count]}=await client.query('SELECT count(*)::int AS n FROM vpn_enrollment_requests WHERE account_id=$1',[targetId]);
        if(count.n>request.body.limit){await client.query('ROLLBACK');return reply.code(409).send({error:'limit_below_usage'});}
        details={limit:request.body.limit};
      }
      if(action==='revoke_vpn_key'){
        const {rows:[key]}=await client.query('SELECT id,server_id FROM vpn_enrollment_requests WHERE id=$1 AND account_id=$2 FOR UPDATE',[request.body.requestId,targetId]);
        if(!key){await client.query('ROLLBACK');return reply.code(409).send({error:'request_not_found'});}
        details={requestId:key.id,serverId:key.server_id};
      }
      const failure=await factor(client,actorId,otp);
      if(failure){await client.query('COMMIT');return reply.code(failure.status).send({error:failure.error});}
      if(subscriptionChange){
        details=await applySubscription(client,targetId,actorId,subscriptionChange);
      }else if(action==='set_vpn_limit'){
        await client.query('UPDATE accounts SET vpn_key_limit=$1 WHERE id=$2',[request.body.limit,targetId]);
      }else if(action==='revoke_vpn_key'){
        await client.query('UPDATE vpn_managed_peers SET revoked=true,confirmed_state=NULL,confirmed_at=NULL WHERE request_id=$1 AND NOT revoked',[request.body.requestId]);
        await client.query('DELETE FROM vpn_enrollment_requests WHERE id=$1 AND account_id=$2',[request.body.requestId,targetId]);
      }else if(action==='block'){
        await client.query('UPDATE accounts SET disabled=true WHERE id=$1',[targetId]);
        await client.query('UPDATE vpn_managed_peers SET revoked=true,confirmed_state=NULL,confirmed_at=NULL WHERE request_id IN (SELECT id FROM vpn_enrollment_requests WHERE account_id=$1) AND NOT revoked',[targetId]);
        await client.query('DELETE FROM vpn_enrollment_requests WHERE account_id=$1',[targetId]);
        await client.query('DELETE FROM vpn_access_devices WHERE account_id=$1 OR recipient_account_id=$1',[targetId]);
        await client.query('UPDATE vpn_device_invitations SET revoked_at=now() WHERE owner_account_id=$1 AND consumed_at IS NULL AND revoked_at IS NULL',[targetId]);
        await client.query('DELETE FROM vpn_access_keys WHERE account_id=$1',[targetId]);
      }else if(action==='unblock'){
        await client.query('UPDATE accounts SET disabled=false WHERE id=$1',[targetId]);
      }else if(action==='grant_admin'||action==='remove_admin'){
        await client.query('UPDATE accounts SET role=$1 WHERE id=$2',[action==='grant_admin'?'admin':'user',targetId]);
      }
      if(!['set_vpn_limit','revoke_vpn_key','grant_subscription','cancel_subscription'].includes(action))await client.query('DELETE FROM sessions WHERE account_id=$1',[targetId]);
      await client.query('INSERT INTO admin_audit(actor_id,target_id,action,reason,details) VALUES($1,$2,$3,$4,$5)',[actorId,targetId,action,reason,JSON.stringify(details)]);
      await client.query('COMMIT');
      return {ok:true};
    }catch(error){await client.query('ROLLBACK');throw error;}finally{client.release();}
  });
}
