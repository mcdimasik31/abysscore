import {randomUUID} from 'node:crypto';
import {hashToken,validPassword,verifyPassword} from './security.js';
import {prepareSubscription,applySubscription} from './subscriptions.js';
const uuid={type:'string',pattern:'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'};
const planCode={type:'string',enum:['standard','family']};
const days={type:'integer',enum:[7,14,30,60,90,180,360]};
const amountMinor={type:'integer',minimum:1,maximum:100000000};
const currency={type:'string',enum:['RUB']};
const object=(properties,required=Object.keys(properties))=>({type:'object',additionalProperties:false,properties,required});
const limited={rateLimit:{max:8,timeWindow:'1 minute'}};
const err=(reply,status,error)=>reply.code(status).send({error});
const orderFields='id,account_id,plan_code,days,amount_minor,currency,status,created_at,expires_at,confirmed_at';
function publicOrder(x){
 return {id:x.id,planCode:x.plan_code,days:x.days,amountMinor:x.amount_minor,currency:x.currency,
 status:x.status==='pending'&&new Date(x.expires_at).getTime()<=Date.now()?'expired':x.status,
 createdAt:x.created_at,expiresAt:x.expires_at,confirmedAt:x.confirmed_at};
}
async function liveSession(db,request){
 const session=await db.query('SELECT id FROM sessions WHERE id=$1 AND account_id=$2 AND access_hash=$3 AND access_expires_at>now() AND refresh_expires_at>now() FOR UPDATE',[request.account.session_id,request.account.id,hashToken(request.headers.authorization.slice(7))]);
 return session.rowCount>0;
}
async function purchaseAllowed(db,id,plan,term,options){
 const {rows:[current]}=await db.query('SELECT plan_code FROM vpn_entitlements WHERE account_id=$1',[id]);
 if(current?.plan_code!=='none'&&current?.plan_code!==plan)return {error:'paid_plan_change_unavailable'};
 return prepareSubscription(db,id,'grant_subscription',plan,term,options);
}
export function registerOrderRoutes(app,pool,{authenticate}){
 app.get('/v1/prices',{preHandler:authenticate},async()=>{
  const {rows}=await pool.query("SELECT p.plan_code,p.days,p.amount_minor,p.currency FROM vpn_prices p JOIN vpn_plans v ON v.code=p.plan_code WHERE p.enabled AND v.enabled AND v.code IN ('standard','family') AND p.days IN (7,14,30,60,90,180,360) ORDER BY v.key_limit,p.days");
  return {prices:rows.map(x=>({planCode:x.plan_code,days:x.days,amountMinor:x.amount_minor,currency:x.currency}))};
 });
 app.get('/v1/orders',{preHandler:authenticate},async request=>{
  const {rows}=await pool.query('SELECT '+orderFields+' FROM vpn_orders WHERE account_id=$1 ORDER BY created_at DESC,id LIMIT 50',[request.account.id]);
  return {orders:rows.map(publicOrder)};
 });
 app.post('/v1/orders',{preHandler:authenticate,config:limited,schema:{body:object({planCode,days,amountMinor,currency})}},async(request,reply)=>{
  const id=request.account.id,body=request.body,db=await pool.connect();
  try{
   await db.query('BEGIN');
   const account=await db.query('SELECT id FROM accounts WHERE id=$1 AND NOT disabled FOR UPDATE',[id]);
   if(!account.rowCount||!await liveSession(db,request)){await db.query('ROLLBACK');return err(reply,401,'invalid_credentials');}
   await db.query("UPDATE vpn_orders SET status='expired' WHERE account_id=$1 AND status='pending' AND expires_at<=now()",[id]);
   const {rows:[prior]}=await db.query("SELECT "+orderFields+" FROM vpn_orders WHERE account_id=$1 AND status='pending' FOR UPDATE",[id]);
   if(prior){
    if(prior.plan_code!==body.planCode||prior.days!==body.days||prior.amount_minor!==body.amountMinor||prior.currency!==body.currency){await db.query('ROLLBACK');return err(reply,409,'pending_order_exists');}
    await db.query('COMMIT');return {order:publicOrder(prior)};
   }
   const change=await purchaseAllowed(db,id,body.planCode,body.days);
   if(change.error){await db.query('ROLLBACK');return err(reply,409,change.error);}
   const {rows:[price]}=await db.query('SELECT amount_minor,currency FROM vpn_prices WHERE plan_code=$1 AND days=$2 AND enabled FOR SHARE',[body.planCode,body.days]);
   if(!price||price.amount_minor!==body.amountMinor||price.currency!==body.currency){await db.query('ROLLBACK');return err(reply,409,'price_changed');}
   const {rows:[row]}=await db.query("INSERT INTO vpn_orders(id,account_id,plan_code,days,amount_minor,currency,expires_at) VALUES($1,$2,$3,$4,$5,$6,now()+interval '24 hours') RETURNING "+orderFields,[randomUUID(),id,body.planCode,body.days,price.amount_minor,price.currency]);
   await db.query('COMMIT');return reply.code(201).send({order:publicOrder(row)});
  }catch(e){await db.query('ROLLBACK');throw e;}finally{db.release();}
 });
 app.post('/v1/orders/:id/cancel',{preHandler:authenticate,config:limited,schema:{params:object({id:uuid})}},async(request,reply)=>{
  const db=await pool.connect(),id=request.account.id;
  try{
   await db.query('BEGIN');
   const account=await db.query('SELECT id FROM accounts WHERE id=$1 AND NOT disabled FOR UPDATE',[id]);
   if(!account.rowCount||!await liveSession(db,request)){await db.query('ROLLBACK');return err(reply,401,'invalid_credentials');}
   const result=await db.query("UPDATE vpn_orders SET status='cancelled' WHERE id=$1 AND account_id=$2 AND status='pending' AND expires_at>now()",[request.params.id,id]);
   await db.query('COMMIT');
   if(!result.rowCount)return err(reply,409,'order_unavailable');
   return {ok:true};
  }catch(e){await db.query('ROLLBACK');throw e;}finally{db.release();}
 });
}
export function registerAdminOrderRoutes(app,pool,{requireAdmin,passwordWork,factor,passwordOnly=false}){
 const adminBody=properties=>object(properties,Object.keys(properties).filter(key=>!passwordOnly||key!=='otp'));
 async function finance(request,reply){
  await requireAdmin(request,reply);
  if(!reply.sent&&request.account.role!=='superadmin')return err(reply,403,'admin_forbidden');
 }
 app.get('/v1/admin/prices',{preHandler:finance},async()=>{
  const {rows}=await pool.query("SELECT plan_code,days,amount_minor,currency,enabled FROM vpn_prices ORDER BY plan_code,days");
  return {prices:rows.map(x=>({planCode:x.plan_code,days:x.days,amountMinor:x.amount_minor,currency:x.currency,enabled:x.enabled}))};
 });
 app.get('/v1/admin/orders',{preHandler:finance,schema:{querystring:object({after:uuid},[])}},async request=>{
  const {rows}=await pool.query('SELECT '+orderFields+',payment_reference,(SELECT username FROM accounts WHERE id=o.account_id) AS username FROM vpn_orders o WHERE ($1::uuid IS NULL OR o.id>$1) ORDER BY o.id LIMIT 51',[request.query.after||null]);
  const page=rows.slice(0,50);
  const {rows:[stats]}=await pool.query("SELECT count(*) FILTER(WHERE status='confirmed')::int AS confirmed,count(*) FILTER(WHERE status='pending' AND expires_at>now())::int AS pending,COALESCE(sum(amount_minor) FILTER(WHERE status='confirmed'),0)::text AS gross_minor FROM vpn_orders");
  return {orders:page.map(x=>({...publicOrder(x),accountId:x.account_id,username:x.username,paymentReference:x.payment_reference})),next:rows.length>50?page.at(-1).id:null,stats:{confirmed:stats.confirmed,pending:stats.pending,grossMinor:stats.gross_minor,currency:'RUB'}};
 });
 const proof={reason:{type:'string',minLength:3,maxLength:240},currentPassword:{type:'string',minLength:1,maxLength:256},otp:{type:'string',pattern:'^[0-9]{6}$'}};
 async function mutate(request,reply,work,targetId=null){
  const actorId=request.account.id,{currentPassword,otp}=request.body,reason=request.body.reason.trim();
  if(reason.length<3||!validPassword(currentPassword))return err(reply,400,'invalid_request');
  const {rows:[initial]}=await pool.query('SELECT password_hash FROM accounts WHERE id=$1 AND NOT disabled',[actorId]);
  if(!initial)return err(reply,401,'invalid_credentials');
  const verified=await passwordWork(()=>verifyPassword(initial.password_hash,currentPassword));
  if(verified.saturated)return err(reply,503,'try_again');
  if(!verified.value)return err(reply,403,'invalid_current_password');
  const db=await pool.connect();
  try{
   await db.query('BEGIN');
   await db.query('SELECT pg_advisory_xact_lock($1)',[87956008]);
   const {rows}=await db.query('SELECT id,role,disabled,password_hash,mfa_secret FROM accounts WHERE id=ANY($1::uuid[]) ORDER BY id FOR UPDATE',[[actorId,...(targetId?[targetId]:[])]]);
   const actor=rows.find(x=>x.id===actorId),target=rows.find(x=>x.id===targetId);
   if(!actor||actor.disabled||actor.password_hash!==initial.password_hash||!await liveSession(db,request)){await db.query('ROLLBACK');return err(reply,401,'invalid_credentials');}
   if(actor.role!=='superadmin'||(!passwordOnly&&!actor.mfa_secret)||(targetId&&(!target||target.disabled||target.role==='superadmin'))){await db.query('ROLLBACK');return err(reply,403,'admin_forbidden');}
   const failure=await factor(db,actorId,otp);
   if(failure){await db.query('COMMIT');return err(reply,failure.status,failure.error);}
   const result=await work(db,actorId,reason);
   if(result.error){await db.query('ROLLBACK');return err(reply,409,result.error);}
   await db.query('COMMIT');return result.body;
  }catch(e){await db.query('ROLLBACK');if(e.code==='23505')return err(reply,409,'payment_reference_used');throw e;}finally{db.release();}
 }
 app.post('/v1/admin/prices',{preHandler:finance,config:limited,schema:{body:adminBody({planCode,days,amountMinor,currency,enabled:{type:'boolean'},...proof})}},async(request,reply)=>mutate(request,reply,async(db,actor,reason)=>{
  const b=request.body;
  const {rows:[plan]}=await db.query('SELECT code FROM vpn_plans WHERE code=$1 AND enabled FOR SHARE',[b.planCode]);
  if(!plan)return {error:'plan_unavailable'};
  await db.query('INSERT INTO vpn_prices(plan_code,days,amount_minor,currency,enabled) VALUES($1,$2,$3,$4,$5) ON CONFLICT(plan_code,days) DO UPDATE SET amount_minor=EXCLUDED.amount_minor,currency=EXCLUDED.currency,enabled=EXCLUDED.enabled,updated_at=now()',[b.planCode,b.days,b.amountMinor,b.currency,b.enabled]);
  await db.query("INSERT INTO admin_audit(actor_id,target_id,action,reason,details) VALUES($1,$1,'set_price',$2,$3)",[actor,reason,JSON.stringify({planCode:b.planCode,days:b.days,amountMinor:b.amountMinor,currency:b.currency,enabled:b.enabled})]);
  return {body:{ok:true}};
 }));
 // Manual reconciliation only. A trusted operator must verify receipt in an external payment system.
 app.post('/v1/admin/orders/:id/confirm',{preHandler:finance,config:limited,schema:{params:object({id:uuid}),body:adminBody({
  amountMinor,currency,paymentReference:{type:'string',pattern:'^[A-Za-z0-9][A-Za-z0-9._:-]{7,127}$'},...proof
 })}},async(request,reply)=>{
  const id=request.params.id,b=request.body;
  const {rows:[initial]}=await pool.query('SELECT account_id FROM vpn_orders WHERE id=$1',[id]);
  if(!initial?.account_id)return err(reply,409,'order_unavailable');
  return mutate(request,reply,async(db,actor,reason)=>{
   const {rows:[order]}=await db.query('SELECT *,expires_at>now() AS valid FROM vpn_orders WHERE id=$1 FOR UPDATE',[id]);
   if(!order||order.account_id!==initial.account_id)return {error:'order_unavailable'};
   if(order.amount_minor!==b.amountMinor||order.currency!==b.currency)return {error:'payment_amount_mismatch'};
   if(order.status==='confirmed')return order.payment_reference===b.paymentReference?{body:{ok:true,alreadyConfirmed:true}}:{error:'order_unavailable'};
   if(order.status!=='pending'||!order.valid)return {error:'order_unavailable'};
   const change=await purchaseAllowed(db,order.account_id,order.plan_code,order.days,{allowLegacy:true,legacyDeviceLimit:order.legacy_device_limit});
   if(change.error)return change;
   await db.query("UPDATE vpn_orders SET status='confirmed',confirmed_at=now(),payment_reference=$1 WHERE id=$2",[b.paymentReference,id]);
   await applySubscription(db,order.account_id,actor,change,'manual_payment');
   await db.query("INSERT INTO admin_audit(actor_id,target_id,action,reason,details) VALUES($1,$2,'confirm_order',$3,$4)",[actor,id,reason,JSON.stringify({planCode:order.plan_code,days:order.days,amountMinor:order.amount_minor,currency:order.currency,accountId:order.account_id})]);
   return {body:{ok:true,alreadyConfirmed:false}};
  },initial.account_id);
 });
}
