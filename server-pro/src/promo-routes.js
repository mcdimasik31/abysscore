import {randomUUID} from 'node:crypto';
import {newToken,hashToken,validPassword,verifyPassword} from './security.js';
import {prepareSubscription,applySubscription} from './subscriptions.js';
const uuid={type:'string',pattern:'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'};
const object=(properties,required=Object.keys(properties))=>({type:'object',additionalProperties:false,properties,required});
const limited={rateLimit:{max:8,timeWindow:'1 minute'}};
const err=(reply,status,error)=>reply.code(status).send({error});
export function registerPromoRoutes(app,pool,{authenticate}){
 app.post('/v1/subscription/redeem',{preHandler:authenticate,config:limited,schema:{body:object({code:{type:'string',pattern:'^ACG-[A-Za-z0-9_-]{43}$'}})}},async(request,reply)=>{
  const id=request.account.id,db=await pool.connect();
  try{
   await db.query('BEGIN');
   const account=await db.query('SELECT id FROM accounts WHERE id=$1 AND NOT disabled FOR UPDATE',[id]);
   const session=await db.query('SELECT id FROM sessions WHERE id=$1 AND account_id=$2 AND access_hash=$3 AND access_expires_at>now() AND refresh_expires_at>now() FOR UPDATE',[request.account.session_id,id,hashToken(request.headers.authorization.slice(7))]);
   if(!account.rowCount||!session.rowCount){await db.query('ROLLBACK');return err(reply,401,'invalid_credentials');}
   const {rows:[promo]}=await db.query('SELECT *,expires_at>now() AS valid FROM vpn_promotions WHERE code_hash=$1 FOR UPDATE',[hashToken(request.body.code.slice(4))]);
   if(!promo){await db.query('ROLLBACK');return err(reply,409,'promo_unavailable');}
   const prior=await db.query('SELECT promotion_id FROM vpn_promotion_redemptions WHERE promotion_id=$1 AND account_id=$2',[promo.id,id]);
   // Duplicate delivery never grants a second term.
   if(prior.rowCount){await db.query('COMMIT');return {alreadyRedeemed:true};}
   if(promo.disabled||!promo.valid||promo.uses>=promo.max_uses){await db.query('ROLLBACK');return err(reply,409,'promo_unavailable');}
   if(promo.kind==='trial'){
    const used=await db.query("SELECT 1 FROM vpn_promotion_redemptions WHERE account_id=$1 AND kind='trial'",[id]);
    const history=await db.query('SELECT 1 FROM vpn_subscription_events WHERE account_id=$1 LIMIT 1',[id]);
    const subscription=await db.query('SELECT 1 FROM vpn_subscriptions WHERE account_id=$1',[id]);
    if(used.rowCount||history.rowCount||subscription.rowCount){await db.query('ROLLBACK');return err(reply,409,'trial_unavailable');}
   }
   const change=await prepareSubscription(db,id,'grant_subscription',promo.plan_code,promo.days,{allowLegacy:true,legacyDeviceLimit:promo.legacy_device_limit});
   if(change.error){await db.query('ROLLBACK');return err(reply,409,change.error);}
   await applySubscription(db,id,null,change,promo.kind);
   await db.query('INSERT INTO vpn_promotion_redemptions(promotion_id,account_id,kind) VALUES($1,$2,$3)',[promo.id,id,promo.kind]);
   await db.query('UPDATE vpn_promotions SET uses=uses+1 WHERE id=$1',[promo.id]);
   await db.query('COMMIT');return {alreadyRedeemed:false,planCode:change.planCode,expiresAt:change.expiresAt};
  }catch(e){await db.query('ROLLBACK');throw e;}finally{db.release();}
 });
 app.get('/v1/subscription/promotions',{preHandler:authenticate},async request=>{
  const {rows}=await pool.query('SELECT p.id,p.kind,p.plan_code,p.days,r.created_at FROM vpn_promotion_redemptions r JOIN vpn_promotions p ON p.id=r.promotion_id WHERE r.account_id=$1 ORDER BY r.created_at DESC,p.id LIMIT 50',[request.account.id]);
  return {redemptions:rows.map(x=>({id:x.id,kind:x.kind,planCode:x.plan_code,days:x.days,createdAt:x.created_at}))};
 });
}
export function registerAdminPromoRoutes(app,pool,{requireAdmin,passwordWork,factor,passwordOnly=false}){
 const adminBody=properties=>object(properties,Object.keys(properties).filter(key=>!passwordOnly||key!=='otp'));
 app.get('/v1/admin/promotions',{preHandler:requireAdmin,schema:{querystring:object({after:uuid},[])}},async request=>{
  const {rows}=await pool.query('SELECT id,kind,plan_code,days,max_uses,uses,expires_at,disabled,created_at FROM vpn_promotions WHERE ($1::uuid IS NULL OR id>$1) ORDER BY id LIMIT 51',[request.query.after||null]);
  const page=rows.slice(0,50);
  return {promotions:page.map(x=>({id:x.id,kind:x.kind,planCode:x.plan_code,days:x.days,maxUses:x.max_uses,uses:x.uses,expiresAt:x.expires_at,disabled:x.disabled,createdAt:x.created_at})),next:rows.length>50?page.at(-1).id:null};
 });
 const password={type:'string',minLength:1,maxLength:256},otp={type:'string',pattern:'^[0-9]{6}$'},reason={type:'string',minLength:3,maxLength:240};
 async function mutate(request,reply,work){
  if(request.account.role!=='superadmin')return err(reply,403,'admin_forbidden');
  const id=request.account.id,{currentPassword,otp}=request.body,reason=request.body.reason.trim();
  if(reason.length<3||!validPassword(currentPassword))return err(reply,400,'invalid_request');
  const {rows:[initial]}=await pool.query('SELECT password_hash FROM accounts WHERE id=$1 AND NOT disabled',[id]);
  if(!initial)return err(reply,401,'invalid_credentials');
  const verified=await passwordWork(()=>verifyPassword(initial.password_hash,currentPassword));
  if(verified.saturated)return err(reply,503,'try_again');
  if(!verified.value)return err(reply,403,'invalid_current_password');
  const db=await pool.connect();
  try{
   await db.query('BEGIN');
   const {rows:[actor]}=await db.query('SELECT role,disabled,password_hash,mfa_secret FROM accounts WHERE id=$1 FOR UPDATE',[id]);
   if(!actor||actor.disabled||actor.password_hash!==initial.password_hash){await db.query('ROLLBACK');return err(reply,401,'invalid_credentials');}
   const session=await db.query('SELECT id FROM sessions WHERE id=$1 AND account_id=$2 AND access_hash=$3 AND access_expires_at>now() AND refresh_expires_at>now() FOR UPDATE',[request.account.session_id,id,hashToken(request.headers.authorization.slice(7))]);
   if(!session.rowCount){await db.query('ROLLBACK');return err(reply,401,'invalid_credentials');}
   if(actor.role!=='superadmin'||(!passwordOnly&&!actor.mfa_secret)){await db.query('ROLLBACK');return err(reply,403,'admin_forbidden');}
   const failure=await factor(db,id,otp);
   if(failure){await db.query('COMMIT');return err(reply,failure.status,failure.error);}
   const result=await work(db,id,reason);
   if(result.error){await db.query('ROLLBACK');return err(reply,409,result.error);}
   await db.query('COMMIT');return reply.code(result.code||200).send(result.body);
  }catch(e){await db.query('ROLLBACK');throw e;}finally{db.release();}
 }
 app.post('/v1/admin/promotions',{preHandler:requireAdmin,config:limited,schema:{body:adminBody({
  kind:{type:'string',enum:['promo','gift','trial']},planCode:{type:'string',enum:['standard','family']},
  days:{type:'integer',minimum:1,maximum:366},maxUses:{type:'integer',minimum:1,maximum:10000},
  validDays:{type:'integer',minimum:1,maximum:366},reason,currentPassword:password,otp
 })}},async(request,reply)=>{
  const {kind,planCode,days,maxUses,validDays}=request.body;
  if((kind==='gift'&&maxUses!==1)||(kind==='trial'&&(planCode!=='standard'||days>7)))return err(reply,400,'invalid_promotion');
  return mutate(request,reply,async(db,actor,reason)=>{
   const plan=await db.query('SELECT code FROM vpn_plans WHERE code=$1 AND enabled FOR SHARE',[planCode]);
   if(!plan.rowCount)return {error:'plan_unavailable'};
   const id=randomUUID(),secret=newToken();
   const {rows:[row]}=await db.query("INSERT INTO vpn_promotions(id,code_hash,kind,plan_code,days,max_uses,expires_at) VALUES($1,$2,$3,$4,$5,$6,now()+($7::int*interval '1 day')) RETURNING expires_at",[id,hashToken(secret),kind,planCode,days,maxUses,validDays]);
   await db.query("INSERT INTO admin_audit(actor_id,target_id,action,reason,details) VALUES($1,$2,'create_promotion',$3,$4)",[actor,id,reason,JSON.stringify({kind,planCode,days,maxUses,validDays})]);
   return {code:201,body:{id,code:'ACG-'+secret,expiresAt:row.expires_at}};
  });
 });
 app.post('/v1/admin/promotions/:id/disable',{preHandler:requireAdmin,config:limited,schema:{params:object({id:uuid}),body:adminBody({reason,currentPassword:password,otp})}},async(request,reply)=>mutate(request,reply,async(db,actor,reason)=>{
  const result=await db.query('UPDATE vpn_promotions SET disabled=true WHERE id=$1 AND NOT disabled',[request.params.id]);
  if(!result.rowCount)return {error:'promo_unavailable'};
  await db.query("INSERT INTO admin_audit(actor_id,target_id,action,reason) VALUES($1,$2,'disable_promotion',$3)",[actor,request.params.id,reason]);
  return {body:{ok:true}};
 }));
}
