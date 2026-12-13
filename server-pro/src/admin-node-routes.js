import {hashToken,validPassword,verifyPassword,newToken} from './security.js';

const uuid={type:'string',pattern:'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'};
const actions=['node_pause','node_resume','node_maintenance','node_end_maintenance','node_disable','node_enable','node_rotate_token'];
export function allowedNodeAction(node,action){
  if(!node||!actions.includes(action))return false;
  switch(action){
    case 'node_pause': return node.enabled&&node.accepting_requests;
    case 'node_resume': return node.enabled&&!node.accepting_requests&&node.health!=='maintenance';
    case 'node_maintenance': return node.enabled&&node.health!=='maintenance';
    case 'node_end_maintenance': return node.enabled&&node.health==='maintenance';
    case 'node_disable': return node.enabled;
    case 'node_enable': return !node.enabled;
    case 'node_rotate_token': return !node.accepting_requests;
    default:return false;
  }
}
export function registerAdminNodeRoutes(app,pool,{requireAdmin,passwordWork,factor,passwordOnly=false}){
  app.get('/v1/admin/nodes',{preHandler:requireAdmin,schema:{querystring:{
    type:'object',additionalProperties:false,properties:{after:uuid}
  }}},async request=>{
    const {rows}=await pool.query(
      "SELECT s.id,s.name,s.country_code,s.city,s.protocol,s.enabled,s.accepting_requests,CASE WHEN s.health='maintenance' THEN 'maintenance' WHEN s.health_checked_at>now()-interval '2 minutes' THEN s.health ELSE 'unknown' END AS health,s.health_checked_at,n.capacity,n.provision_enabled,CASE WHEN n.last_seen_at>now()-interval '2 minutes' THEN n.local_peer_count ELSE NULL END AS local_peer_count,n.last_seen_at,n.token_rotated_at,(SELECT count(*)::int FROM vpn_managed_peers m WHERE m.server_id=s.id AND (m.revoked OR m.request_id IS NULL) AND m.confirmed_state IS DISTINCT FROM 'absent') AS pending_revocations,(SELECT count(*)::int FROM vpn_enrollment_requests r WHERE r.server_id=s.id) AS requests FROM vpn_servers s LEFT JOIN vpn_nodes n ON n.server_id=s.id WHERE ($1::uuid IS NULL OR s.id>$1) ORDER BY s.id LIMIT 51",
      [request.query.after||null]);
    const page=rows.slice(0,50);
    return {nodes:page.map(x=>({id:x.id,name:x.name,countryCode:x.country_code,city:x.city,protocol:x.protocol,
      enabled:x.enabled,acceptingRequests:x.accepting_requests,health:x.health,checkedAt:x.health_checked_at,
      capacity:x.capacity,provisionEnabled:!!x.provision_enabled,localPeerCount:x.local_peer_count,lastSeenAt:x.last_seen_at,
      pendingRevocations:x.pending_revocations,requests:x.requests,tokenRotatedAt:x.token_rotated_at})),next:rows.length>50?page.at(-1).id:null};
  });
  app.post('/v1/admin/nodes/:id/action',{preHandler:requireAdmin,config:{rateLimit:{max:10,timeWindow:'1 minute'}},schema:{
    params:{type:'object',additionalProperties:false,required:['id'],properties:{id:uuid}},
    body:{type:'object',additionalProperties:false,required:passwordOnly?['action','reason','currentPassword']:['action','reason','currentPassword','otp'],properties:{
      action:{type:'string',enum:actions},reason:{type:'string',minLength:3,maxLength:240},
      currentPassword:{type:'string',minLength:1,maxLength:256},otp:{type:'string',pattern:'^[0-9]{6}$'}
    }}
  }},async(request,reply)=>{
    if(request.account.role!=='superadmin')return reply.code(403).send({error:'admin_forbidden'});
    const actorId=request.account.id,id=request.params.id,{action,currentPassword,otp}=request.body,reason=request.body.reason.trim();
    if(reason.length<3||!validPassword(currentPassword))return reply.code(400).send({error:'invalid_request'});
    const {rows:[initial]}=await pool.query('SELECT password_hash FROM accounts WHERE id=$1 AND NOT disabled',[actorId]);
    if(!initial)return reply.code(401).send({error:'invalid_credentials'});
    const verified=await passwordWork(()=>verifyPassword(initial.password_hash,currentPassword));
    if(verified.saturated)return reply.code(503).send({error:'try_again'});
    if(!verified.value)return reply.code(403).send({error:'invalid_current_password'});
    const client=await pool.connect();
    try{
      await client.query('BEGIN');
      await client.query('SELECT pg_advisory_xact_lock($1)',[87956008]);
      const {rows:[actor]}=await client.query('SELECT role,disabled,password_hash,mfa_secret FROM accounts WHERE id=$1 FOR UPDATE',[actorId]);
      if(!actor||actor.disabled||actor.password_hash!==initial.password_hash){await client.query('ROLLBACK');return reply.code(401).send({error:'invalid_credentials'});}
      const session=await client.query('SELECT id FROM sessions WHERE id=$1 AND account_id=$2 AND access_hash=$3 AND access_expires_at>now() AND refresh_expires_at>now() FOR UPDATE',
        [request.account.session_id,actorId,hashToken(request.headers.authorization.slice(7))]);
      if(!session.rowCount){await client.query('ROLLBACK');return reply.code(401).send({error:'invalid_credentials'});}
      if(actor.role!=='superadmin'||(!passwordOnly&&!actor.mfa_secret)){await client.query('ROLLBACK');return reply.code(403).send({error:'admin_forbidden'});}
      // Lock in the same joined order as the agent for token rotation.
      if(action==='node_rotate_token'){
        const locked=await client.query('SELECT n.server_id FROM vpn_nodes n JOIN vpn_servers s ON s.id=n.server_id WHERE n.server_id=$1 FOR UPDATE OF n,s',[id]);
        if(!locked.rowCount){await client.query('ROLLBACK');return reply.code(409).send({error:'node_state_conflict'});}
      }
      const {rows:[node]}=await client.query('SELECT id,enabled,accepting_requests,health FROM vpn_servers WHERE id=$1 FOR UPDATE',[id]);
      if(!allowedNodeAction(node,action)){await client.query('ROLLBACK');return reply.code(409).send({error:'node_state_conflict'});}
      const failure=await factor(client,actorId,otp);
      if(failure){await client.query('COMMIT');return reply.code(failure.status).send({error:failure.error});}
      let newNodeToken=null;
      if(action==='node_rotate_token'){
        newNodeToken=newToken();
        await client.query('UPDATE vpn_nodes SET token_hash=$1,token_rotated_at=now(),last_seen_at=NULL,local_peer_count=NULL,agent_version=NULL WHERE server_id=$2',[hashToken(newNodeToken),id]);
        await client.query("UPDATE vpn_servers SET health=CASE WHEN health='maintenance' THEN 'maintenance' ELSE 'unknown' END,health_checked_at=NULL,accepting_requests=false WHERE id=$1",[id]);
        await client.query('UPDATE vpn_managed_peers SET confirmed_state=NULL,confirmed_at=NULL WHERE server_id=$1',[id]);
      }
      if(action==='node_pause')await client.query('UPDATE vpn_servers SET accepting_requests=false WHERE id=$1',[id]);
      if(action==='node_resume')await client.query('UPDATE vpn_servers SET accepting_requests=true WHERE id=$1',[id]);
      if(action==='node_maintenance')await client.query("UPDATE vpn_servers SET accepting_requests=false,health='maintenance',health_checked_at=now() WHERE id=$1",[id]);
      if(action==='node_end_maintenance'||action==='node_enable')
        await client.query("UPDATE vpn_servers SET enabled=true,accepting_requests=false,health='unknown',health_checked_at=NULL WHERE id=$1",[id]);
      if(action==='node_disable'){
        // Keep node credentials and durable tombstones so the agent can finish removing peers.
        await client.query("UPDATE vpn_servers SET enabled=false,accepting_requests=false WHERE id=$1",[id]);
        await client.query('UPDATE vpn_managed_peers SET revoked=true,confirmed_state=NULL,confirmed_at=NULL WHERE server_id=$1 AND NOT revoked',[id]);
        await client.query('DELETE FROM vpn_enrollment_requests WHERE server_id=$1',[id]);
      }
      await client.query('INSERT INTO admin_audit(actor_id,target_id,action,reason) VALUES($1,$2,$3,$4)',[actorId,id,action,reason]);
      await client.query('COMMIT');
      return newNodeToken?{ok:true,nodeToken:newNodeToken}:{ok:true};
    }catch(error){await client.query('ROLLBACK');throw error;}finally{client.release();}
  });
}
