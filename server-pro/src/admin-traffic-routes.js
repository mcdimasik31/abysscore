export function registerTrafficRoutes(app,pool,{requireAdmin}){
 const options={preHandler:requireAdmin,config:{rateLimit:{max:20,timeWindow:'1 minute'}}};
 const allowed=(req,reply)=>req.account.role==='superadmin'&&req.account.mfa_enabled||reply.code(403).send({error:'admin_forbidden'});
 async function state(){
  const {rows:[r]}=await pool.query("SELECT sampled_at,matched,unmatched,sources,sampled_at>now()-interval '3 minutes' AS fresh FROM vpn_traffic_collector WHERE singleton");
  return r?{state:r.fresh?(r.sources===2?'fresh':r.sources===0?'unavailable':'partial'):'stale',sampledAt:r.sampled_at,matched:r.matched,unmatched:r.unmatched,sources:r.sources}:{state:'unavailable'};
 }
 app.get('/v1/admin/infrastructure/traffic',options,async(req,reply)=>{
  if(allowed(req,reply)!==true)return;
  return state();
 });
 app.get('/v1/admin/accounts/:id/traffic',{...options,schema:{params:{type:'object',additionalProperties:false,required:['id'],properties:{id:{type:'string',pattern:'^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$'}}},querystring:{type:'object',additionalProperties:false,properties:{range:{enum:['today','7d','30d','90d']}}}}},async(req,reply)=>{
  if(allowed(req,reply)!==true)return;
  const {rows:[account]}=await pool.query('SELECT id FROM accounts WHERE id=$1',[req.params.id]);
  if(!account)return reply.code(404).send({error:'account_not_found'});
  const days=({today:1,'7d':7,'30d':30,'90d':90})[req.query.range||'30d'];
  const {rows}=await pool.query("SELECT day::text,protocol,rx::text,tx::text,intervals FROM vpn_traffic_daily WHERE account_id=$1 AND day BETWEEN (now() AT TIME ZONE 'UTC')::date-($2::int-1) AND (now() AT TIME ZONE 'UTC')::date ORDER BY day DESC,protocol",[account.id,days]);
  const totals=rows.reduce((s,r)=>({rx:s.rx+BigInt(r.rx),tx:s.tx+BigInt(r.tx),intervals:s.intervals+r.intervals}),{rx:0n,tx:0n,intervals:0});
  return {collector:await state(),days,rows,totals:{rx:totals.rx.toString(),tx:totals.tx.toString(),intervals:totals.intervals}};
 });
}
