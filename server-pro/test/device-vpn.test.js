import {test} from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes,randomUUID} from 'node:crypto';
import {createPool} from '../src/db.js';
import {makeApp} from '../src/app.js';
import {hashToken} from '../src/security.js';
test('device-scoped VPN isolation and revocation',{skip:!process.env.DATABASE_URL},async()=>{
 const pool=createPool(),app=await makeApp(pool),username='devvpn_'+randomBytes(6).toString('hex'),server=randomUUID(),nodeToken=randomBytes(32).toString('base64url'),serverKey=randomBytes(32).toString('base64');
 const req=(method,url,payload,authorization)=>app.inject({method,url,...(payload?{payload}:{}),headers:authorization?{authorization}:{}});
 const password='unique device password',identity={interfaceName:'abyss0',publicKey:serverKey},node='Node '+nodeToken;
 try{
  const reg=await req('POST','/v1/auth/register',{username,password});assert.equal(reg.statusCode,201);
  const {account,accessToken}=reg.json(),owner='Bearer '+accessToken;
  await pool.query("INSERT INTO vpn_subscriptions(account_id,plan_code,expires_at) VALUES($1,'standard',now()+interval '1 day')",[account.id]);
  const issued=await req('POST','/v1/access/key',{currentPassword:password},owner);assert.equal(issued.statusCode,200);
  const devices=[];
  for(let i=0;i<2;i++){
   const deviceToken=randomBytes(32).toString('base64url');
   const activated=await req('POST','/v1/access/activate',{accessKey:issued.json().accessKey,deviceToken,name:'Android '+i},owner);
   assert.equal(activated.statusCode,201);devices.push({auth:'Device '+deviceToken,id:activated.json().deviceId});
  }
  await pool.query("INSERT INTO vpn_servers(id,name,country_code,city,protocol,enabled,accepting_requests) VALUES($1,'CI','DE','Test','WireGuard',true,true)",[server]);
  await pool.query("INSERT INTO vpn_nodes(server_id,token_hash,interface_name,server_public_key,pool_prefix,capacity,provision_enabled,endpoint_ipv4,endpoint_port,dns_ipv4) VALUES($1,$2,'abyss0',$3,'10.92.4',4,true,'192.0.2.1',51820,'10.92.4.1')",[server,hashToken(nodeToken),serverKey]);
  const payload={serverId:server,publicKey:randomBytes(32).toString('base64'),deviceName:'CI'};
  assert.equal((await req('POST','/v1/vpn/requests',payload,owner)).statusCode,409);
  const first=await req('POST','/v1/vpn/requests',payload,devices[0].auth);assert.equal(first.statusCode,201);
  const id=first.json().id,url='/v1/vpn/requests/'+id;
  assert.equal((await req('POST','/v1/vpn/requests',payload,devices[1].auth)).statusCode,409);
  assert.equal((await req('POST','/v1/vpn/requests',{...payload,publicKey:randomBytes(32).toString('base64')},devices[0].auth)).json().error,'request_limit');
  assert.equal((await req('GET','/v1/vpn/requests',null,devices[1].auth)).json().requests.length,0);
  await req('DELETE',url,null,devices[1].auth);
  assert.equal((await req('GET','/v1/vpn/requests',null,devices[0].auth)).json().requests.length,1);
  await req('POST','/v1/agent/heartbeat',{...identity,healthy:true,version:'test',peerCount:0},node);
  await req('POST','/v1/agent/plan',identity,node);
  assert.equal((await req('POST','/v1/agent/ack',{...identity,results:[{id,state:'present'}]},node)).json().accepted,1);
  assert.equal((await req('GET',url+'/connection',null,devices[0].auth)).statusCode,200);
  assert.equal((await req('GET',url+'/connection',null,devices[1].auth)).statusCode,409);
  assert.equal((await req('GET',url+'/connection',null,owner)).statusCode,409);
  const auth=await req('GET',url+'/authorization',null,devices[0].auth);
  assert.equal(auth.statusCode,200);assert.ok(auth.json().remainingSeconds>0&&auth.json().remainingSeconds<=86400);
  assert.equal((await req('GET',url+'/authorization',null,devices[1].auth)).statusCode,403);
  assert.equal((await req('GET',url+'/authorization',null,owner)).statusCode,403);
  assert.equal((await req('DELETE','/v1/access/devices/'+devices[0].id,null,owner)).statusCode,204);
  assert.equal((await req('GET',url+'/connection',null,devices[0].auth)).statusCode,401);
  assert.equal((await req('GET',url+'/authorization',null,devices[0].auth)).statusCode,401);
  assert.equal((await req('POST','/v1/agent/plan',identity,node)).json().peers[0].desired,'absent');
 }finally{await app.close();await pool.query('DELETE FROM accounts WHERE username=$1',[username]);await pool.query('DELETE FROM vpn_managed_peers WHERE server_id=$1',[server]);await pool.query('DELETE FROM vpn_servers WHERE id=$1',[server]);await pool.end();}
});
