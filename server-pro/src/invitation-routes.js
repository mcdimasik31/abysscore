import {randomUUID} from 'node:crypto';
import {newAccessKey} from './access-key.js';
import {hashToken} from './security.js';

const uuid={type:'string',pattern:'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'};
const object=(properties,required=Object.keys(properties))=>({type:'object',additionalProperties:false,properties,required});
const limited={rateLimit:{max:8,timeWindow:'1 minute'}};
const paid=['standard','medium','family'];
const fail=(status,error)=>({status,body:{error}});
const inviteHash=key=>hashToken('invite:v1:'+key);

async function lockAccounts(db,ids){
 const unique=[...new Set(ids)];
 const {rows}=await db.query('SELECT id,disabled FROM accounts WHERE id=ANY($1::uuid[]) ORDER BY id FOR UPDATE',[unique]);
 return rows.length===unique.length&&rows.every(x=>!x.disabled);
}
async function liveSession(db,request){
 const {rowCount}=await db.query('SELECT id FROM sessions WHERE id=$1 AND account_id=$2 AND access_hash=$3 AND access_expires_at>now() AND refresh_expires_at>now() FOR UPDATE',
 [request.account.session_id,request.account.id,hashToken(request.headers.authorization.slice(7))]);
 return rowCount>0;
}
async function entitlement(db,id){
 const {rows:[e]}=await db.query('SELECT plan_code,expires_at,effective_limit FROM vpn_entitlements WHERE account_id=$1 AND (expires_at IS NULL OR expires_at>clock_timestamp())',[id]);
 return e&&paid.includes(e.plan_code)&&e.effective_limit>0?e:null;
}
async function seats(db,id){
 return (await db.query('SELECT count(*)::int AS n FROM vpn_access_devices WHERE account_id=$1',[id])).rows[0].n;
}
export function registerInvitationRoutes(app,pool,{authenticate,activationBudget}){
 async function transaction(reply,work){
  const db=await pool.connect();
  try{
   await db.query('BEGIN');
   const result=await work(db);
   await db.query(result.status>=400?'ROLLBACK':'COMMIT');
   return reply.code(result.status).send(result.body);
  }catch(error){await db.query('ROLLBACK');throw error;}finally{db.release();}
 }
 app.get('/v1/access/invitations',{preHandler:authenticate},async request=>{
  const {rows}=await pool.query('SELECT id,created_at,expires_at,consumed_at,revoked_at FROM vpn_device_invitations WHERE owner_account_id=$1 ORDER BY created_at DESC,id LIMIT 50',[request.account.id]);
  return {invitations:rows.map(x=>({id:x.id,createdAt:x.created_at,expiresAt:x.expires_at,status:x.consumed_at?'consumed':x.revoked_at?'revoked':new Date(x.expires_at).getTime()<=Date.now()?'expired':'pending'}))};
 });
 app.post('/v1/access/invitations',{preHandler:authenticate,config:limited},async(request,reply)=>transaction(reply,async db=>{
  const owner=request.account.id;
  if(!await lockAccounts(db,[owner])||!await liveSession(db,request))return fail(401,'invalid_credentials');
  const e=await entitlement(db,owner);
  if(!e)return fail(409,'subscription_required');
  if(await seats(db,owner)>=e.effective_limit)return fail(409,'device_limit');
  await db.query('UPDATE vpn_device_invitations SET revoked_at=now() WHERE owner_account_id=$1 AND consumed_at IS NULL AND revoked_at IS NULL',[owner]);
  for(let i=0;i<5;i++){
   const key=newAccessKey();
   const {rows:[invite]}=await db.query("INSERT INTO vpn_device_invitations(id,owner_account_id,key_hash,expires_at) VALUES($1,$2,$3,LEAST(clock_timestamp()+interval '24 hours',COALESCE($4::timestamptz,clock_timestamp()+interval '24 hours'))) ON CONFLICT(key_hash) DO NOTHING RETURNING id,expires_at",[randomUUID(),owner,inviteHash(key),e.expires_at]);
   if(invite)return {status:201,body:{id:invite.id,key,expiresAt:invite.expires_at}};
  }
  return fail(503,'try_again');
 }));
 app.delete('/v1/access/invitations/:id',{preHandler:authenticate,config:limited,schema:{params:object({id:uuid})}},async(request,reply)=>transaction(reply,async db=>{
  const owner=request.account.id;
  if(!await lockAccounts(db,[owner])||!await liveSession(db,request))return fail(401,'invalid_credentials');
  await db.query('UPDATE vpn_device_invitations SET revoked_at=now() WHERE id=$1 AND owner_account_id=$2 AND consumed_at IS NULL AND revoked_at IS NULL',[request.params.id,owner]);
  return {status:204};
 }));
 app.post('/v1/access/invitations/redeem',{preHandler:authenticate,config:limited,schema:{body:object({key:{type:'string',pattern:'^[A-Z0-9]{24}$',minLength:24,maxLength:24},deviceToken:{type:'string',pattern:'^[A-Za-z0-9_-]{43}$',minLength:43,maxLength:43},name:{type:'string',minLength:1,maxLength:80}})}},async(request,reply)=>{
  const {key,deviceToken}=request.body,name=request.body.name.trim(),recipient=request.account.id;
  if(!name)return reply.code(400).send({error:'invalid_request'});
  if(activationBudget&&!activationBudget(key,reply))return;
  return transaction(reply,async db=>{
   const hash=inviteHash(key);
   const {rows:[initial]}=await db.query('SELECT id,owner_account_id FROM vpn_device_invitations WHERE key_hash=$1',[hash]);
   if(!initial||initial.owner_account_id===recipient)return fail(409,'invitation_unavailable');
   const owner=initial.owner_account_id;
   // Both account rows are locked in UUID order, before locking the invitation or session.
   if(!await lockAccounts(db,[owner,recipient])||!await liveSession(db,request))return fail(409,'invitation_unavailable');
   const {rows:[invite]}=await db.query('SELECT id FROM vpn_device_invitations WHERE id=$1 AND key_hash=$2 AND consumed_at IS NULL AND revoked_at IS NULL AND expires_at>clock_timestamp() FOR UPDATE',[initial.id,hash]);
   const e=await entitlement(db,owner);
   if(!invite||!e)return fail(409,'invitation_unavailable');
   if(await seats(db,owner)>=e.effective_limit)return fail(409,'device_limit');
   const id=randomUUID();
   const inserted=await db.query('INSERT INTO vpn_access_devices(id,account_id,recipient_account_id,invitation_id,token_hash,name) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(token_hash) DO NOTHING RETURNING id',[id,owner,recipient,invite.id,hashToken(deviceToken),name]);
   if(!inserted.rowCount)return fail(409,'device_conflict');
   await db.query('UPDATE vpn_device_invitations SET consumed_at=now(),consumed_by=$2 WHERE id=$1',[invite.id,recipient]);
   return {status:201,body:{deviceId:id,planCode:e.plan_code,expiresAt:e.expires_at,lifetime:e.expires_at===null}};
  });
 });
}
