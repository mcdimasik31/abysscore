import {confirmedAwgProfile} from './awg-profile.js';
import { hashToken } from './security.js';
import { validInterface,validPool,validPublicKey } from './node-utils.js';

const identity={
  interfaceName:{type:'string',minLength:1,maxLength:15},
  publicKey:{type:'string',minLength:44,maxLength:44},
  profileHash:{type:'string',pattern:'^[0-9a-f]{64}$'}
};
const schema=(extra={})=>({body:{type:'object',additionalProperties:false,required:['interfaceName','publicKey',...Object.keys(extra)],properties:{...identity,...extra}}});
const limited={rateLimit:{max:90,timeWindow:'1 minute'}};
const uuid={type:'string',pattern:'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'};
function error(reply,code,reason){return reply.code(code).send({error:reason});}

export function registerProvisionRoutes(app,pool){
  // Serializes plan creation and acknowledgment with the reservation allocator.
  async function nodeTransaction(request,reply,work){
    const token=request.headers.authorization?.match(/^Node ([A-Za-z0-9_-]{43})$/)?.[1];
    if(!token)return error(reply,401,'invalid_node');
    const {interfaceName,publicKey}=request.body;
    if(!validInterface(interfaceName)||!validPublicKey(publicKey))return error(reply,400,'invalid_request');
    const client=await pool.connect();
    try{
      await client.query('BEGIN');
      const {rows:[node]}=await client.query('SELECT n.*,s.enabled,s.accepting_requests,s.protocol,s.health,s.health_checked_at>now()-interval \'2 minutes\' AS fresh_heartbeat FROM vpn_nodes n JOIN vpn_servers s ON s.id=n.server_id WHERE n.token_hash=$1 FOR UPDATE OF n,s',[hashToken(token)]);
      if(!node||node.interface_name!==interfaceName||node.server_public_key!==publicKey){await client.query('ROLLBACK');return error(reply,401,'invalid_node');}
      const awg=node.protocol==='AmneziaWG'&&confirmedAwgProfile(node)&&request.body.profileHash===node.awg_profile_hash;
      if((node.protocol!=='WireGuard'&&!awg)||!node.provision_enabled||!/^abyss[a-zA-Z0-9_-]{0,10}$/.test(interfaceName)||!validPool(node.pool_prefix)){
        await client.query('ROLLBACK');return error(reply,409,'provision_disabled');
      }
      const result=await work(client,node);
      await client.query('COMMIT');
      return result;
    }catch(e){await client.query('ROLLBACK');throw e;}finally{client.release();}
  }

  async function markRevoked(client,node){
    // Once revoked, never silently reactivate the same key.
    await client.query(
      'UPDATE vpn_managed_peers m SET revoked=true,confirmed_state=NULL,confirmed_at=NULL WHERE m.server_id=$1 AND NOT m.revoked AND (NOT $2::boolean OR m.request_id IS NULL OR NOT EXISTS (SELECT 1 FROM vpn_enrollment_requests r JOIN accounts a ON a.id=r.account_id WHERE r.id=m.request_id AND NOT a.disabled AND EXISTS (SELECT 1 FROM vpn_eligible_requests e WHERE e.id=r.id)))',
      [node.server_id,node.enabled]);
  }

  app.post('/v1/agent/plan',{schema:schema(),config:limited},async(request,reply)=>nodeTransaction(request,reply,async(client,node)=>{
    await markRevoked(client,node);
    if(node.enabled&&node.accepting_requests&&node.health==='online'&&node.fresh_heartbeat){
      const {rows}=await client.query(
        'SELECT r.id,r.public_key,v.slot FROM vpn_enrollment_requests r JOIN accounts a ON a.id=r.account_id JOIN vpn_address_reservations v ON v.request_id=r.id AND v.server_id=r.server_id WHERE r.server_id=$1 AND NOT a.disabled AND EXISTS (SELECT 1 FROM vpn_eligible_requests e WHERE e.id=r.id) AND NOT EXISTS (SELECT 1 FROM vpn_managed_peers m WHERE m.id=r.id OR (m.server_id=r.server_id AND (m.public_key=r.public_key OR m.slot=v.slot))) ORDER BY r.created_at,r.id FOR UPDATE OF r',
        [node.server_id]);
      for(const row of rows){
        await client.query('INSERT INTO vpn_managed_peers(id,request_id,server_id,public_key,slot) VALUES($1,$1,$2,$3,$4) ON CONFLICT DO NOTHING',[row.id,node.server_id,row.public_key,row.slot]);
      }
    }
    const {rows}=await client.query('SELECT id,public_key,slot,revoked,request_id FROM vpn_managed_peers WHERE server_id=$1 ORDER BY slot',[node.server_id]);
    return {mode:node.protocol==='AmneziaWG'?'amneziawg31_provision_v1':'wireguard_provision_v1',...(node.protocol==='AmneziaWG'?{profileHash:node.awg_profile_hash}:{}),leaseSeconds:120,pool:node.pool_prefix,peers:rows.map(x=>({id:x.id,publicKey:x.public_key,address:node.pool_prefix+'.'+x.slot+'/32',desired:x.revoked||!x.request_id?'absent':'present'}))};
  }));

  app.post('/v1/agent/ack',{bodyLimit:32768,schema:schema({results:{type:'array',maxItems:253,items:{type:'object',additionalProperties:false,required:['id','state'],properties:{id:uuid,state:{type:'string',enum:['present','absent']}}}}}),config:limited},
    async(request,reply)=>nodeTransaction(request,reply,async(client,node)=>{
      await markRevoked(client,node);
      if(new Set(request.body.results.map(x=>x.id)).size!==request.body.results.length)return {accepted:0};
      let accepted=0;
      for(const result of request.body.results){
        const {rowCount}=await client.query(
          "UPDATE vpn_managed_peers SET confirmed_state=$1,confirmed_at=now() WHERE id=$2 AND server_id=$3 AND (($1='absent' AND (revoked OR request_id IS NULL)) OR ($1='present' AND NOT revoked AND request_id IS NOT NULL))",
          [result.state,result.id,node.server_id]);
        accepted+=rowCount;
      }
      return {accepted};
    }));
}
