import {test} from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes,randomUUID} from 'node:crypto';
import {createPool} from '../src/db.js';
import {makeApp} from './fixtures/legacy-app.js';
import {hashToken} from '../src/security.js';
test('connection endpoint enforces ownership, reservation, fresh confirmation and revocation',{skip:!process.env.DATABASE_URL},async()=>{
 const pool=createPool(),app=await makeApp(pool);
 const names=[1,2].map(n=>'conn_'+n+'_'+randomBytes(6).toString('hex')),id=randomUUID(),key=randomBytes(32).toString('base64'),token=randomBytes(32).toString('base64url');
 const req=(method,url,payload,authorization)=>app.inject({method,url,...(payload?{payload}:{}),headers:authorization?{authorization}:{}});
 const node='Node '+token,identity={interfaceName:'abyss0',publicKey:key};
 try{
  await pool.query("INSERT INTO vpn_servers(id,name,country_code,city,protocol,enabled,accepting_requests) VALUES($1,'CI','DE','Test','WireGuard',true,true)",[id]);
  await pool.query("INSERT INTO vpn_nodes(server_id,token_hash,interface_name,server_public_key,pool_prefix,capacity,provision_enabled,endpoint_ipv4,endpoint_port,dns_ipv4) VALUES($1,$2,'abyss0',$3,'10.91.4',1,true,'192.0.2.1',51820,'10.91.4.1')",[id,hashToken(token),key]);
  const accounts=[];
  for(const username of names){
   const response=await req('POST','/v1/auth/register',{username,password:'unique test password'});assert.equal(response.statusCode,201);accounts.push('Bearer '+response.json().accessToken);
  }
  const [a,b]=accounts;
  const reg=await req('POST','/v1/vpn/requests',{serverId:id,publicKey:randomBytes(32).toString('base64'),deviceName:'CI'},a);assert.equal(reg.statusCode,201);
  const peer=reg.json().id,url='/v1/vpn/requests/'+peer+'/connection';
  assert.equal((await req('GET',url,null,a)).statusCode,409);
  await req('POST','/v1/agent/heartbeat',{...identity,healthy:true,version:'test',peerCount:0},node);
  await req('POST','/v1/agent/plan',identity,node);
  assert.equal((await req('POST','/v1/agent/ack',{...identity,results:[{id:peer,state:'present'}]},node)).json().accepted,1);
  assert.equal((await req('GET',url,null,b)).statusCode,409);
  const ready=await req('GET',url,null,a);assert.equal(ready.statusCode,200);assert.equal(ready.json().endpoint,'192.0.2.1:51820');
  await pool.query("UPDATE vpn_managed_peers SET confirmed_at=now()-interval '3 minutes' WHERE id=$1",[peer]);
  assert.equal((await req('GET',url,null,a)).statusCode,409);
  await req('DELETE','/v1/vpn/requests/'+peer,null,a);
  assert.equal((await req('GET',url,null,a)).statusCode,409);
 }finally{await app.close();await pool.query('DELETE FROM accounts WHERE username=ANY($1::text[])',[names]);await pool.query('DELETE FROM vpn_managed_peers WHERE server_id=$1',[id]);await pool.query('DELETE FROM vpn_servers WHERE id=$1',[id]);await pool.end();}
});
