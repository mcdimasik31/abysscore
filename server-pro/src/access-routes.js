import {randomUUID} from 'node:crypto';
import {hashToken,validToken,validPassword,verifyPassword} from './security.js';
import {accessKeyPattern,parseAccessKey,rotateAccessKey} from './access-key.js';
const uuid={type:'string',pattern:'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'};
const token={type:'string',pattern:'^[A-Za-z0-9_-]{43}$'};
const object=(properties,required=Object.keys(properties))=>({type:'object',additionalProperties:false,properties,required});
const paid=['standard','medium','family'];
const limit={rateLimit:{max:8,timeWindow:'1 minute'}};
const err=(reply,status,error)=>reply.code(status).send({error});
export async function activeDevice(db,secret){
 if(!validToken(secret))return null;
 const {rows:[row]}=await db.query("SELECT d.id,d.account_id,d.recipient_account_id,d.name,e.plan_code,e.expires_at,e.effective_limit FROM vpn_access_devices d JOIN accounts a ON a.id=d.account_id JOIN vpn_entitlements e ON e.account_id=d.account_id WHERE d.token_hash=$1 AND NOT a.disabled AND (d.recipient_account_id IS NULL OR EXISTS (SELECT 1 FROM accounts recipient WHERE recipient.id=d.recipient_account_id AND NOT recipient.disabled)) AND e.plan_code IN ('standard','medium','family') AND (SELECT count(*) FROM vpn_access_devices x WHERE x.account_id=d.account_id AND (x.created_at,x.id)<=(d.created_at,d.id))<=e.effective_limit",[hashToken(secret)]);
 return row||null;
}
export function registerAccessRoutes(app,pool,{authenticate,passwordWork,factor,lockActive,activationBudget}){
 app.get('/v1/access',{preHandler:authenticate},async(request,reply)=>{
  const id=request.account.id;
  const {rows:[info]}=await pool.query('SELECT e.plan_code,e.expires_at,e.effective_limit,k.created_at AS key_created_at,k.key_version FROM vpn_entitlements e LEFT JOIN vpn_access_keys k ON k.account_id=e.account_id WHERE e.account_id=$1',[id]);
  if(!info)return err(reply,401,'invalid_credentials');
  const {rows}=await pool.query('SELECT d.id,d.name,d.created_at,d.recipient_account_id,a.username AS recipient_username FROM vpn_access_devices d LEFT JOIN accounts a ON a.id=d.recipient_account_id WHERE d.account_id=$1 ORDER BY d.created_at,d.id',[id]);
  const {rows:received}=await pool.query("SELECT d.id,d.name,d.created_at,e.plan_code,e.expires_at,(NOT owner.disabled AND e.plan_code IN ('standard','medium','family') AND (SELECT count(*) FROM vpn_access_devices x WHERE x.account_id=d.account_id AND (x.created_at,x.id)<=(d.created_at,d.id))<=e.effective_limit) AS entitled FROM vpn_access_devices d JOIN accounts owner ON owner.id=d.account_id JOIN vpn_entitlements e ON e.account_id=d.account_id WHERE d.recipient_account_id=$1 AND d.account_id<>$1 ORDER BY d.created_at,d.id",[id]);
  return {planCode:info.plan_code,expiresAt:info.expires_at,lifetime:info.plan_code!=='none'&&info.expires_at===null,deviceLimit:paid.includes(info.plan_code)?info.effective_limit:0,hasKey:!!info.key_created_at,keyVersion:info.key_version??null,devices:rows.map(x=>({id:x.id,name:x.name,createdAt:x.created_at,recipientAccountId:x.recipient_account_id,recipientUsername:x.recipient_username})),receivedDevices:received.map(x=>({id:x.id,name:x.name,createdAt:x.created_at,planCode:x.plan_code,expiresAt:x.expires_at,lifetime:x.entitled&&x.expires_at===null,entitled:x.entitled}))};
 });
 app.post('/v1/access/key',{preHandler:authenticate,config:limit,schema:{body:object({currentPassword:{type:'string',minLength:1,maxLength:256},otp:{type:'string',pattern:'^[0-9]{6}$'}},['currentPassword'])}},async(request,reply)=>{
  const id=request.account.id,{currentPassword,otp}=request.body;
  if(!validPassword(currentPassword))return err(reply,400,'invalid_request');
  const {rows:[initial]}=await pool.query('SELECT password_hash FROM accounts WHERE id=$1 AND NOT disabled',[id]);
  if(!initial)return err(reply,401,'invalid_credentials');
  const verified=await passwordWork(()=>verifyPassword(initial.password_hash,currentPassword));
  if(verified.saturated)return err(reply,503,'try_again');
  if(!verified.value)return err(reply,403,'invalid_current_password');
  const db=await pool.connect();
  try{
   await db.query('BEGIN');
   if(!await lockActive(db,request,initial.password_hash)){await db.query('ROLLBACK');return err(reply,401,'invalid_credentials');}
   const {rows:[e]}=await db.query('SELECT plan_code FROM vpn_entitlements WHERE account_id=$1',[id]);
   if(!e||!paid.includes(e.plan_code)){await db.query('ROLLBACK');return err(reply,409,'subscription_required');}
   const failure=await factor(db,id,otp);
   if(failure){await db.query('COMMIT');return err(reply,failure.status,failure.error);}
   const secret=await rotateAccessKey(db,id);
   if(!secret){await db.query('ROLLBACK');return err(reply,503,'try_again');}
   await db.query('COMMIT');return {accessKey:secret,keyVersion:2};
  }catch(e){await db.query('ROLLBACK');throw e;}finally{db.release();}
 });
 app.post('/v1/access/activate',{config:limit,schema:{body:object({accessKey:{type:'string',pattern:accessKeyPattern,maxLength:46},deviceToken:token,name:{type:'string',minLength:1,maxLength:80}})}},async(request,reply)=>{
  const {accessKey,deviceToken}=request.body,name=request.body.name.trim();
  const parsed=parseAccessKey(accessKey);
  if(!name||!parsed)return err(reply,400,'invalid_request');
  // New owner keys are not guest invitations. Legacy keys remain compatible until rotation.
  if(parsed.version===2){await authenticate(request,reply);if(reply.sent)return;}
  if(activationBudget&&!activationBudget(accessKey,reply))return;
  const db=await pool.connect();
  try{
   await db.query('BEGIN');
   const {rows:[owner]}=await db.query('SELECT a.id FROM vpn_access_keys k JOIN accounts a ON a.id=k.account_id WHERE k.key_hash=$1 AND k.key_version=$2 AND NOT a.disabled FOR UPDATE OF a',[parsed.hash,parsed.version]);
   if(!owner||(parsed.version===2&&owner.id!==request.account.id)){await db.query('ROLLBACK');return err(reply,401,'invalid_access_key');}
   if(parsed.version===2){
    const session=await db.query('SELECT id FROM sessions WHERE id=$1 AND account_id=$2 AND access_hash=$3 AND access_expires_at>now() AND refresh_expires_at>now() FOR UPDATE',[request.account.session_id,owner.id,hashToken(request.headers.authorization.slice(7))]);
    if(!session.rowCount){await db.query('ROLLBACK');return err(reply,401,'invalid_credentials');}
   }
   const still=await db.query('SELECT account_id FROM vpn_access_keys WHERE account_id=$1 AND key_hash=$2 AND key_version=$3',[owner.id,parsed.hash,parsed.version]);
   const {rows:[e]}=await db.query('SELECT plan_code,effective_limit FROM vpn_entitlements WHERE account_id=$1',[owner.id]);
   if(!still.rowCount||!e||!paid.includes(e.plan_code)){await db.query('ROLLBACK');return err(reply,401,'invalid_access_key');}
   const hash=hashToken(deviceToken);
   const {rows:[prior]}=await db.query('SELECT id,account_id,recipient_account_id FROM vpn_access_devices WHERE token_hash=$1',[hash]);
   if(prior){
    const current=await activeDevice(db,deviceToken);
    if(prior.account_id!==owner.id||!current||(prior.recipient_account_id!==null&&prior.recipient_account_id!==owner.id)||(parsed.version===1&&prior.recipient_account_id!==null)){await db.query('ROLLBACK');return err(reply,409,'device_conflict');}
    if(parsed.version===2&&prior.recipient_account_id===null)await db.query('UPDATE vpn_access_devices SET recipient_account_id=$2 WHERE id=$1',[prior.id,owner.id]);
    await db.query('COMMIT');return {deviceId:prior.id,planCode:e.plan_code};
   }
   const {rows:[count]}=await db.query('SELECT count(*)::int AS n FROM vpn_access_devices WHERE account_id=$1',[owner.id]);
   if(count.n>=e.effective_limit){await db.query('ROLLBACK');return err(reply,409,'device_limit');}
   const id=randomUUID();
   const inserted=await db.query('INSERT INTO vpn_access_devices(id,account_id,token_hash,name,recipient_account_id) VALUES($1,$2,$3,$4,$5) ON CONFLICT(token_hash) DO NOTHING RETURNING id',[id,owner.id,hash,name,parsed.version===2?owner.id:null]);
   if(!inserted.rowCount){await db.query('ROLLBACK');return err(reply,409,'device_conflict');}
   await db.query('COMMIT');return reply.code(201).send({deviceId:id,planCode:e.plan_code});
  }catch(e){await db.query('ROLLBACK');throw e;}finally{db.release();}
 });
 app.get('/v1/access/device',async(request,reply)=>{
  const secret=request.headers.authorization?.match(/^Device ([A-Za-z0-9_-]{43})$/)?.[1];
  const d=await activeDevice(pool,secret);
  if(!d)return err(reply,401,'device_revoked');
  return {deviceId:d.id,recipientAccountId:d.recipient_account_id,planCode:d.plan_code,expiresAt:d.expires_at,lifetime:d.expires_at===null,deviceLimit:d.effective_limit};
 });
 app.delete('/v1/access/devices/:id',{preHandler:authenticate,config:limit,schema:{params:object({id:uuid})}},async(request,reply)=>{
  const db=await pool.connect();
  try{
   await db.query('BEGIN');
   const {rows:[device]}=await db.query('SELECT account_id FROM vpn_access_devices WHERE id=$1 AND (account_id=$2 OR recipient_account_id=$2)',[request.params.id,request.account.id]);
   const ids=[...new Set([request.account.id,...(device?[device.account_id]:[])])];
   const {rows:locked}=await db.query('SELECT id,disabled FROM accounts WHERE id=ANY($1::uuid[]) ORDER BY id FOR UPDATE',[ids]);
   if(!locked.some(x=>x.id===request.account.id&&!x.disabled)){await db.query('ROLLBACK');return err(reply,401,'invalid_credentials');}
   const session=await db.query('SELECT id FROM sessions WHERE id=$1 AND account_id=$2 AND access_hash=$3 AND access_expires_at>now() AND refresh_expires_at>now() FOR UPDATE',[request.account.session_id,request.account.id,hashToken(request.headers.authorization.slice(7))]);
   if(!session.rowCount){await db.query('ROLLBACK');return err(reply,401,'invalid_credentials');}
   await db.query('DELETE FROM vpn_access_devices WHERE (account_id=$1 OR recipient_account_id=$1) AND id=$2',[request.account.id,request.params.id]);
   await db.query('COMMIT');return reply.code(204).send();
  }catch(e){await db.query('ROLLBACK');throw e;}finally{db.release();}
 });
}
