import {test} from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes,randomUUID} from 'node:crypto';
import {createPool} from '../src/db.js';
import {makeApp} from '../src/app.js';
import {hashToken} from '../src/security.js';
import {sealAwgProfile} from '../src/awg-profile.js';
const key=()=>randomBytes(32).toString('base64');
const profile=()=>({version:'3.1',parameters:{Jc:4,Jmin:10,Jmax:50,S1:12,S2:12,S3:12,S4:12,H1:1,H2:2,H3:3,H4:4,HeaderProtectionKey:key(),RekeyAfterTime:'100-120',RekeyTimeout:'3-7',RejectAfterTime:'150-180',KeepaliveTimeout:'5-15',MaxHandshakeAttempts:'15-20',RandomTrailers:'on',DisableCookies:'on'}});
test('AWG device enrollment, profile secrecy, fresh authorization and durable revocation',{skip:!process.env.DATABASE_URL},async()=>{
 const pool=createPool(),app=await makeApp(pool),server=randomUUID(),nodeToken=randomBytes(32).toString('base64url'),serverKey=key();
 const username='awg_'+randomBytes(7).toString('hex'),password='AWG fixture password';
 const p=profile(),sealed=sealAwgProfile(p,server),node='Node '+nodeToken;
 const identity={interfaceName:'abyssawg0',publicKey:serverKey,profileHash:sealed.hash};
 const req=(method,url,payload,authorization)=>app.inject({method,url,...(payload?{payload}:{}),headers:authorization?{authorization}:{}});
 const beat=(patch={})=>req('POST','/v1/agent/heartbeat',{...identity,healthy:true,version:'awg-test',peerCount:0,...patch},node);
 try{
  const reg=await req('POST','/v1/auth/register',{username,password});assert.equal(reg.statusCode,201);
  const {account,accessToken}=reg.json(),owner='Bearer '+accessToken;
  await pool.query("INSERT INTO vpn_subscriptions(account_id,plan_code,expires_at) VALUES($1,'family',now()+interval '7 days')",[account.id]);
  const issued=await req('POST','/v1/access/key',{currentPassword:password},owner);assert.equal(issued.statusCode,200);
  const devices=[];
  for(let i=0;i<2;i++){
   const token=randomBytes(32).toString('base64url');
   const activated=await req('POST','/v1/access/activate',{accessKey:issued.json().accessKey,deviceToken:token,name:'AWG '+i},owner);
   assert.equal(activated.statusCode,201);devices.push({auth:'Device '+token,id:activated.json().deviceId});
  }
  await pool.query("INSERT INTO vpn_servers(id,name,country_code,city,protocol,enabled,accepting_requests) VALUES($1,'AWG CI','DE','Test','AmneziaWG',true,true)",[server]);
  await pool.query("INSERT INTO vpn_nodes(server_id,token_hash,interface_name,server_public_key,pool_prefix,capacity,provision_enabled,endpoint_ipv4,endpoint_port,dns_ipv4,awg_profile_ciphertext,awg_profile_hash) VALUES($1,$2,'abyssawg0',$3,'10.77.0',10,true,'192.0.2.1',41113,'1.0.0.1',$4,$5)",[server,hashToken(nodeToken),serverKey,sealed.ciphertext,sealed.hash]);
  const payload={serverId:server,publicKey:key(),deviceName:'Android AWG'};
  const enrolled=await req('POST','/v1/vpn/requests',payload,devices[0].auth);assert.equal(enrolled.statusCode,201);
  const id=enrolled.json().id,url='/v1/vpn/requests/'+id;
  assert.equal((await req('GET',url+'/connection',null,devices[0].auth)).statusCode,409);
  for(const patch of [{profileHash:'0'.repeat(64)},{profileHash:undefined},{publicKey:key()},{healthy:false}]){
   const b=await beat(patch);assert.equal(b.statusCode,200);assert.equal(b.json().health,'offline');assert.equal(b.json().reserved,0);
   assert.equal((await req('POST','/v1/agent/plan',identity,node)).statusCode,409);
  }
  assert.equal((await beat()).json().reserved,1);
  const plan=await req('POST','/v1/agent/plan',identity,node);assert.equal(plan.statusCode,200);
  assert.equal(plan.json().mode,'amneziawg31_provision_v1');assert.equal(plan.json().profileHash,sealed.hash);
  assert.equal(plan.json().peers[0].desired,'present');assert.equal(plan.json().peers[0].address,'10.77.0.2/32');
  assert.equal(plan.body.includes(p.parameters.HeaderProtectionKey),false);
  assert.equal((await req('POST','/v1/agent/ack',{...identity,profileHash:'0'.repeat(64),results:[{id,state:'present'}]},node)).statusCode,409);
  const ack=await req('POST','/v1/agent/ack',{...identity,results:[{id,state:'present'}]},node);assert.equal(ack.json().accepted,1);
  const conn=await req('GET',url+'/connection',null,devices[0].auth);assert.equal(conn.statusCode,200);
  assert.equal(conn.json().protocol,'AmneziaWG');assert.deepEqual(conn.json().awgProfile,p);
  for(const secret of ['PrivateKey','awg_profile_ciphertext','nodeToken'])assert.equal(conn.body.includes(secret),false);
  for(const auth of [owner,devices[1].auth,node])
   assert.notEqual((await req('GET',url+'/connection',null,auth)).statusCode,200);
  const catalog=await req('GET','/v1/vpn/servers',null,devices[0].auth);assert.equal(catalog.statusCode,200);
  assert.equal(catalog.json().servers.find(s=>s.id===server).smartReady,true);
  for(const forbidden of [p.parameters.HeaderProtectionKey,sealed.ciphertext,sealed.hash,'awgProfile'])
   assert.equal(catalog.body.includes(forbidden),false);
  const authorization=await req('GET',url+'/authorization',null,devices[0].auth);assert.equal(authorization.statusCode,200);
  assert.ok(authorization.json().remainingSeconds>0&&authorization.json().remainingSeconds<=120);
  // A new HTTP request must not renew an old agent acknowledgment.
  await pool.query("UPDATE vpn_managed_peers SET confirmed_at=now()-interval '110 seconds' WHERE id=$1",[id]);
  const ending=await req('GET',url+'/authorization',null,devices[0].auth);assert.equal(ending.statusCode,200);
  assert.ok(ending.json().remainingSeconds>0&&ending.json().remainingSeconds<=10);
  await pool.query("UPDATE vpn_managed_peers SET confirmed_at=now()-interval '121 seconds' WHERE id=$1",[id]);
  assert.equal((await req('GET',url+'/authorization',null,devices[0].auth)).statusCode,403);
  assert.equal((await req('GET',url+'/connection',null,devices[0].auth)).statusCode,409);
  await req('POST','/v1/agent/ack',{...identity,results:[{id,state:'present'}]},node);
  await pool.query("UPDATE vpn_nodes SET awg_profile_ciphertext='v1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' WHERE server_id=$1",[server]);
  assert.equal((await req('GET',url+'/connection',null,devices[0].auth)).statusCode,409);
  await pool.query('UPDATE vpn_nodes SET awg_profile_ciphertext=$1 WHERE server_id=$2',[sealed.ciphertext,server]);
  await beat({profileHash:'0'.repeat(64)});
  assert.equal((await req('GET',url+'/connection',null,devices[0].auth)).statusCode,409);
  assert.equal((await req('GET',url+'/authorization',null,devices[0].auth)).statusCode,403);
  await beat();
  assert.equal((await req('DELETE','/v1/access/devices/'+devices[0].id,null,owner)).statusCode,204);
  assert.equal((await req('GET',url+'/connection',null,devices[0].auth)).statusCode,401);
  assert.equal((await req('POST','/v1/agent/plan',identity,node)).json().peers[0].desired,'absent');
  assert.equal((await req('POST','/v1/agent/ack',{...identity,results:[{id,state:'present'}]},node)).json().accepted,0);
  // Another entitled installation cannot reuse a tombstoned public key.
  assert.equal((await req('POST','/v1/vpn/requests',payload,devices[1].auth)).json().error,'key_retired');
  const second=await req('POST','/v1/vpn/requests',{...payload,publicKey:key()},devices[1].auth);assert.equal(second.statusCode,201);
  await beat();await req('POST','/v1/agent/plan',identity,node);
  const secondId=second.json().id;
  await req('POST','/v1/agent/ack',{...identity,results:[{id:secondId,state:'present'}]},node);
  assert.equal((await req('GET','/v1/vpn/requests/'+secondId+'/connection',null,devices[1].auth)).statusCode,200);
  await pool.query("UPDATE vpn_subscriptions SET expires_at=now()-interval '1 second' WHERE account_id=$1",[account.id]);
  assert.notEqual((await req('GET','/v1/vpn/requests/'+secondId+'/connection',null,devices[1].auth)).statusCode,200);
  const finalPlan=await req('POST','/v1/agent/plan',identity,node);
  assert.equal(finalPlan.json().peers.find(x=>x.id===secondId).desired,'absent');
 }finally{
  await app.close();await pool.query('DELETE FROM accounts WHERE username=$1',[username]);
  await pool.query('DELETE FROM vpn_managed_peers WHERE server_id=$1',[server]);
  await pool.query('DELETE FROM vpn_servers WHERE id=$1',[server]);await pool.end();
 }
});
