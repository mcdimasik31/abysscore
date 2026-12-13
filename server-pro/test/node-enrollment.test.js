import {test} from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes,randomUUID} from 'node:crypto';
import {createPool} from '../src/db.js';
import {makeApp} from './fixtures/legacy-app.js';
import {hashToken} from '../src/security.js';
test('agent authentication, verified interface, unique reservations and capacity',{skip:!process.env.DATABASE_URL},async()=>{
 const pool=createPool(),app=await makeApp(pool);
 const username='node_'+randomBytes(8).toString('hex'),id=randomUUID(),other=randomUUID(),token=randomBytes(32).toString('base64url');
 const key=randomBytes(32).toString('base64');
 const req=(method,url,payload,authorization)=>app.inject({method,url,...(payload?{payload}:{}),headers:authorization?{authorization}:{}});
 try{
  await pool.query("INSERT INTO vpn_servers(id,name,country_code,city,protocol,enabled,accepting_requests) VALUES($1,'test','DE','Test','WireGuard',true,true),($2,'other','DE','Test','WireGuard',true,true)",[id,other]);
  await pool.query("INSERT INTO vpn_nodes(server_id,token_hash,interface_name,server_public_key,pool_prefix,capacity) VALUES($1,$2,'abyss0',$3,'10.99.4',1)",[id,hashToken(token),key]);
  const reg=await req('POST','/v1/auth/register',{username,password:'unique test password'});assert.equal(reg.statusCode,201);
  const auth='Bearer '+reg.json().accessToken;
  for(let i=0;i<2;i++)assert.equal((await req('POST','/v1/vpn/requests',{serverId:id,publicKey:randomBytes(32).toString('base64'),deviceName:'test'+i},auth)).statusCode,201);
  const body={interfaceName:'abyss0',healthy:true,version:'test',peerCount:0,publicKey:key};
  assert.equal((await req('POST','/v1/agent/heartbeat',body,auth)).statusCode,401);
  const bad=await req('POST','/v1/agent/heartbeat',{...body,publicKey:''},'Node '+token);assert.equal(bad.json().health,'offline');
  const beat=()=>req('POST','/v1/agent/heartbeat',body,'Node '+token);
  const results=await Promise.all([beat(),beat()]);
  assert.equal(results.reduce((sum,res)=>sum+res.json().reserved,0),1);
  let rows=(await req('GET','/v1/vpn/requests',null,auth)).json().requests;
  assert.equal(rows.filter(x=>x.status==='reserved').length,1);assert.equal(rows.find(x=>x.status==='reserved').address,'10.99.4.2/32');
  assert.equal(rows.filter(x=>x.status==='pending').length,1);
  assert.equal((await req('DELETE','/v1/vpn/requests/'+rows.find(x=>x.status==='reserved').id,null,auth)).statusCode,204);
  assert.equal((await beat()).json().reserved,1);
  rows=(await req('GET','/v1/vpn/requests',null,auth)).json().requests;
  assert.equal(rows[0].address,'10.99.4.2/32');
 }finally{
  await app.close();await pool.query('DELETE FROM accounts WHERE username=$1',[username]);
  await pool.query('DELETE FROM vpn_servers WHERE id=ANY($1::uuid[])',[[id,other]]);await pool.end();
 }
});
