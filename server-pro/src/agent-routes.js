import {configuredAwgProfile} from './awg-profile.js';
import { hashToken } from './security.js';
import { validInterface,validPool,validPublicKey } from './node-utils.js';

export function registerAgentRoutes(app,pool) {
  const body={
    type:'object',additionalProperties:false,
    required:['interfaceName','healthy','version','peerCount','publicKey'],
    properties:{
      interfaceName:{type:'string',minLength:1,maxLength:15},
      healthy:{type:'boolean'},version:{type:'string',minLength:1,maxLength:32},
      peerCount:{type:'integer',minimum:0,maximum:1000000},
      publicKey:{type:'string',maxLength:44},
      profileHash:{type:'string',pattern:'^[0-9a-f]{64}$'}
    }
  };
  app.post('/v1/agent/heartbeat',{schema:{body},config:{rateLimit:{max:30,timeWindow:'1 minute'}}},async(request,reply)=>{
    // Node credentials are separate from account access tokens.
    const token=request.headers.authorization?.match(/^Node ([A-Za-z0-9_-]{43})$/)?.[1];
    if(!token)return reply.code(401).send({error:'invalid_node'});
    const {interfaceName,healthy,version,peerCount,publicKey,profileHash}=request.body;
    if(!validInterface(interfaceName))return reply.code(400).send({error:'invalid_request'});
    const client=await pool.connect();
    try{
      await client.query('BEGIN');
      const {rows:[node]}=await client.query(
        'SELECT n.*,s.enabled,s.accepting_requests,s.protocol,s.health FROM vpn_nodes n JOIN vpn_servers s ON s.id=n.server_id WHERE n.token_hash=$1 FOR UPDATE OF n,s',
        [hashToken(token)]);
      if(!node){await client.query('ROLLBACK');return reply.code(401).send({error:'invalid_node'});}
      const profileGood=node.protocol!=='AmneziaWG'||!node.provision_enabled||(configuredAwgProfile(node)&&profileHash===node.awg_profile_hash);
      const good=profileGood&&healthy&&validPublicKey(publicKey)&&publicKey===node.server_public_key&&interfaceName===node.interface_name;
      const health=node.health==='maintenance'?'maintenance':good?'online':'offline';
      await client.query('UPDATE vpn_nodes SET last_seen_at=now(),local_peer_count=$1,agent_version=$2,awg_confirmed_profile_hash=$4 WHERE server_id=$3',
        [good?peerCount:null,version,node.server_id,good&&configuredAwgProfile(node)?profileHash:null]);
      await client.query('UPDATE vpn_servers SET health=$1,health_checked_at=now() WHERE id=$2',[health,node.server_id]);
      let reserved=0;
      // This stage only reserves addresses in the database. No live peer changes.
      if(good&&health==='online'&&node.enabled&&node.accepting_requests&&validPool(node.pool_prefix)){
        const {rows:used}=await client.query('SELECT slot FROM vpn_address_reservations WHERE server_id=$1 UNION SELECT slot FROM vpn_managed_peers WHERE server_id=$1',[node.server_id]);
        const occupied=new Set(used.map(x=>x.slot));
        // Lock requests against concurrent cancellation before reserving addresses.
        const {rows:requests}=await client.query(
          'SELECT r.id FROM vpn_enrollment_requests r JOIN accounts a ON a.id=r.account_id LEFT JOIN vpn_address_reservations v ON v.request_id=r.id WHERE r.server_id=$1 AND NOT a.disabled AND v.request_id IS NULL AND EXISTS (SELECT 1 FROM vpn_eligible_requests e WHERE e.id=r.id) ORDER BY r.created_at,r.id LIMIT $2 FOR UPDATE OF r',
          [node.server_id,node.capacity]);
        for(const row of requests){
          let slot=2;
          while(slot<=node.capacity+1&&occupied.has(slot))slot++;
          if(slot>node.capacity+1)break;
          const result=await client.query('INSERT INTO vpn_address_reservations(request_id,server_id,slot) VALUES($1,$2,$3) ON CONFLICT DO NOTHING RETURNING request_id',[row.id,node.server_id,slot]);
          if(result.rowCount){occupied.add(slot);reserved++;}
        }
      }
      await client.query('COMMIT');
      return {health,reserved,mode:'observe_only'};
    }catch(error){await client.query('ROLLBACK');throw error;}finally{client.release();}
  });
}
