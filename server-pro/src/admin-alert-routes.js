import {ALERT_CATEGORIES} from './server-alerts.js';
const idSchema={type:'string',pattern:'^[1-9][0-9]{0,18}$'};
const validId=id=>BigInt(id)<=9223372036854775807n;
export function registerAlertRoutes(app,pool,{requireAdmin}){
 const options={preHandler:requireAdmin,config:{rateLimit:{max:20,timeWindow:'1 minute'}}};
 const allow=(req,reply)=>req.account.role==='superadmin'&&req.account.mfa_enabled||reply.code(403).send({error:'admin_forbidden'});
 const muted=async id=>(await pool.query('SELECT muted FROM server_alert_preferences WHERE account_id=$1',[id])).rows[0]?.muted||[];
 const count=async(id,m)=> (await pool.query("SELECT count(*)::int AS unread FROM server_alert_events e WHERE NOT(e.category=ANY($2::text[])) AND NOT EXISTS(SELECT 1 FROM server_alert_reads r WHERE r.account_id=$1 AND r.event_id=e.id)",[id,m])).rows[0].unread;
 app.get('/v1/admin/alerts/count',options,async(req,reply)=>{
  if(allow(req,reply)!==true)return;
  const id=req.account.id,m=await muted(id);
  return {unread:await count(id,m)};
 });
 app.get('/v1/admin/alerts',{...options,schema:{querystring:{type:'object',additionalProperties:false,properties:{category:{type:'string',enum:['all',...ALERT_CATEGORIES]},filter:{type:'string',enum:['all','unread']},before:idSchema}}}},async(req,reply)=>{
  if(allow(req,reply)!==true)return;
  const id=req.account.id,m=await muted(id),{category='all',filter='all',before}=req.query;
  if(before&&!validId(before))return reply.code(400).send({error:'invalid_request'});
  const {rows}=await pool.query("SELECT e.id::text,e.category,e.severity,e.kind,e.subject,e.state,e.event_at,(r.event_id IS NOT NULL) AS read FROM server_alert_events e LEFT JOIN server_alert_reads r ON r.event_id=e.id AND r.account_id=$1 WHERE NOT(e.category=ANY($2::text[])) AND ($3='all' OR e.category=$3) AND ($4='all' OR r.event_id IS NULL) AND ($5::bigint IS NULL OR e.id<$5) ORDER BY e.id DESC LIMIT 51",[id,m,category,filter,before||null]);
  const {rows:[top]}=await pool.query("SELECT max(id)::text AS latest FROM server_alert_events WHERE NOT(category=ANY($1::text[]))",[m]);
  const page=rows.slice(0,50);
  return {events:page,next:rows.length>50?page.at(-1).id:null,latest:top.latest,muted:m,unread:await count(id,m)};
 });
 app.post('/v1/admin/alerts/read',{...options,schema:{body:{type:'object',additionalProperties:false,properties:{id:idSchema,through:idSchema}}}},async(req,reply)=>{
  if(allow(req,reply)!==true)return;
  const {id,through}=req.body;
  if(Boolean(id)===Boolean(through)||!validId(id||through))return reply.code(400).send({error:'invalid_request'});
  const actor=req.account.id,m=await muted(actor);
  await pool.query("INSERT INTO server_alert_reads(account_id,event_id) SELECT $1,id FROM server_alert_events WHERE NOT(category=ANY($2::text[])) AND (($3::bigint IS NOT NULL AND id=$3) OR ($4::bigint IS NOT NULL AND id<=$4)) ON CONFLICT DO NOTHING",[actor,m,id||null,through||null]);
  return {unread:await count(actor,m)};
 });
 app.put('/v1/admin/alerts/preferences',{...options,schema:{body:{type:'object',additionalProperties:false,required:['muted'],properties:{muted:{type:'array',maxItems:5,uniqueItems:true,items:{type:'string',enum:ALERT_CATEGORIES}}}}}},async(req,reply)=>{
  if(allow(req,reply)!==true)return;
  const id=req.account.id,m=req.body.muted;
  await pool.query("INSERT INTO server_alert_preferences(account_id,muted) VALUES($1,$2) ON CONFLICT(account_id) DO UPDATE SET muted=EXCLUDED.muted",[id,m]);
  return {muted:m,unread:await count(id,m)};
 });
}
