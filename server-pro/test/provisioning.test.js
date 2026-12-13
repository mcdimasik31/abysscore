import {test} from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes,randomUUID} from 'node:crypto';
import {createPool} from '../src/db.js';
import {makeApp} from './fixtures/legacy-app.js';
import {hashToken} from '../src/security.js';
test('managed peer activation, revocation tombstone and stale acknowledgments',{skip:!process.env.DATABASE_URL},async()=>{
 const pool=createPool(),app=await makeApp(pool);
 const username='prov_'+randomBytes(8).toString('hex'),id=randomUUID(),token=randomBytes(32).toString('base64url'),key=randomBytes(32).toString('base64');
 const req=(method,url,payload,authorization)=>app.inject({method,url,...(payload?{payload}:{}),headers:authorization?{authorization}:{}});
 const identity={interfaceName:'abyss0',publicKey:key},node='Node '+token;
 const beat=()=>req('POST','/v1/agent/heartbeat',{...identity,healthy:true,version:'test',peerCount:0},node);
 const plan=()=>req('POST','/v1/agent/plan',identity,node);
 const ack=(peer,state)=>req('POST','/v1/agent/ack',{...identity,results:[{id:peer,state}]},node);
 try{
  await pool.query("INSERT INTO vpn_servers(id,name,country_code,city,protocol,enabled,accepting_requests) VALUES($1,'test','DE','Test','WireGuard',true,true)",[id]);
  await pool.query("INSERT INTO vpn_nodes(server_id,token_hash,interface_name,server_public_key,pool_prefix,capacity) VALUES($1,$2,'abyss0',$3,'10.99.4',1)",[id,hashToken(token),key]);
  const reg=await req('POST','/v1/auth/register',{username,password:'unique test password'});assert.equal(reg.statusCode,201);
  const auth='Bearer '+reg.json().accessToken;
  const publicKey=randomBytes(32).toString('base64');
  const enroll=k=>req('POST','/v1/vpn/requests',{serverId:id,publicKey:k,deviceName:'CI'},auth);
  const first=await enroll(publicKey);assert.equal(first.statusCode,201);const peer=first.json().id;
  assert.equal((await beat()).json().reserved,1);
  assert.equal((await plan()).statusCode,409);
  await pool.query('UPDATE vpn_nodes SET provision_enabled=true WHERE server_id=$1',[id]);
  const issued=await plan();assert.equal(issued.json().leaseSeconds,120);assert.equal(issued.json().peers[0].desired,'present');
  assert.equal((await req('POST','/v1/agent/ack',{...identity,results:[{id:peer,state:'present'},{id:peer,state:'present'}]},node)).json().accepted,0);
  assert.equal((await ack(peer,'present')).json().accepted,1);
  assert.equal((await req('GET','/v1/vpn/requests',null,auth)).json().requests[0].status,'provisioned');
  assert.equal((await req('DELETE','/v1/vpn/requests/'+peer,null,auth)).statusCode,204);
  assert.equal((await ack(peer,'present')).json().accepted,0);
  assert.equal((await plan()).json().peers[0].desired,'absent');
  assert.equal((await ack(peer,'absent')).json().accepted,1);
  assert.equal((await enroll(publicKey)).statusCode,409);
  assert.equal((await enroll(randomBytes(32).toString('base64'))).statusCode,201);
  assert.equal((await beat()).json().reserved,0);
 }finally{
  await app.close();await pool.query('DELETE FROM accounts WHERE username=$1',[username]);
  await pool.query('DELETE FROM vpn_managed_peers WHERE server_id=$1',[id]);await pool.query('DELETE FROM vpn_servers WHERE id=$1',[id]);await pool.end();
 }
});
