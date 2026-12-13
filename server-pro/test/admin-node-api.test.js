import {test} from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes,randomUUID} from 'node:crypto';
import {createPool} from '../src/db.js';
import {makeApp} from './fixtures/legacy-app.js';
import {configuredKey,seal,hotp} from '../src/totp.js';
import {hashToken} from '../src/security.js';
test('A cannot control nodes, A+ can revoke a node and retain tombstones',{skip:!process.env.DATABASE_URL||!process.env.MFA_ENCRYPTION_KEY},async()=>{
 const pool=createPool(),app=await makeApp(pool);
 const names=[1,2].map(n=>'admnode_'+n+'_'+randomBytes(6).toString('hex'));
 const password='unique admin node password',server=randomUUID(),peer=randomUUID(),publicKey=randomBytes(32).toString('base64');
 const req=(method,url,payload,token)=>app.inject({method,url,...(payload?{payload}:{}),headers:token?{authorization:'Bearer '+token}:{}});
 const users=[];
 try{
  for(const username of names){
   const response=await req('POST','/v1/auth/register',{username,password});assert.equal(response.statusCode,201);users.push(response.json());
  }
  const [admin,superadmin]=users,seed=randomBytes(20);
  assert.equal((await req('GET','/v1/admin/nodes',null,admin.accessToken)).statusCode,403);
  await pool.query("UPDATE accounts SET role='admin',mfa_secret=$1 WHERE id=$2",[seal(randomBytes(20),configuredKey(),admin.account.id),admin.account.id]);
  await pool.query("UPDATE accounts SET role='superadmin',mfa_secret=$1 WHERE id=$2",[seal(seed,configuredKey(),superadmin.account.id),superadmin.account.id]);
  await pool.query("INSERT INTO vpn_servers(id,name,country_code,city,protocol,enabled,accepting_requests,health,health_checked_at) VALUES($1,'CI','DE','Test','WireGuard',true,true,'online',now())",[server]);
  await pool.query("INSERT INTO vpn_nodes(server_id,token_hash,interface_name,server_public_key,pool_prefix,capacity,provision_enabled) VALUES($1,$2,'abyss0',$3,'10.92.4',4,true)",[server,hashToken(randomBytes(32).toString('base64url')),randomBytes(32).toString('base64')]);
  await pool.query("INSERT INTO vpn_enrollment_requests(id,account_id,server_id,public_key,device_name) VALUES($1,$2,$3,$4,'CI')",[peer,admin.account.id,server,publicKey]);
  await pool.query("INSERT INTO vpn_address_reservations(request_id,server_id,slot) VALUES($1,$2,2)",[peer,server]);
  await pool.query("INSERT INTO vpn_managed_peers(id,request_id,server_id,public_key,slot,confirmed_state,confirmed_at) VALUES($1,$1,$2,$3,2,'present',now())",[peer,server,publicKey]);
  const url='/v1/admin/nodes/'+server+'/action';
  const body={action:'node_disable',reason:'CI node disable',currentPassword:password,otp:hotp(seed,Math.floor(Date.now()/30000))};
  assert.equal((await req('POST',url,body,admin.accessToken)).statusCode,403);
  assert.equal((await req('POST',url,{...body,currentPassword:'incorrect test password'},superadmin.accessToken)).statusCode,403);
  assert.equal((await req('POST',url,body,superadmin.accessToken)).statusCode,200);
  const row=(await pool.query('SELECT enabled,accepting_requests FROM vpn_servers WHERE id=$1',[server])).rows[0];
  assert.equal(row.enabled,false);assert.equal(row.accepting_requests,false);
  assert.equal((await pool.query('SELECT id FROM vpn_enrollment_requests WHERE id=$1',[peer])).rowCount,0);
  const tombstone=(await pool.query('SELECT revoked,request_id,slot,confirmed_state FROM vpn_managed_peers WHERE id=$1',[peer])).rows[0];
  assert.deepEqual(tombstone,{revoked:true,request_id:null,slot:2,confirmed_state:null});
  const list=await req('GET','/v1/admin/nodes',null,admin.accessToken);assert.equal(list.statusCode,200);
  assert.equal(list.json().nodes.find(n=>n.id===server).pendingRevocations,1);
  assert.equal((await req('POST',url,{...body,action:'node_enable'},superadmin.accessToken)).json().error,'invalid_otp');
  assert.equal((await pool.query("SELECT id FROM admin_audit WHERE target_id=$1 AND action='node_disable'",[server])).rowCount,1);
 }finally{
  await app.close();await pool.query('DELETE FROM admin_audit WHERE target_id=$1',[server]);
  await pool.query('DELETE FROM accounts WHERE username=ANY($1::text[])',[names]);
  await pool.query('DELETE FROM vpn_managed_peers WHERE server_id=$1',[server]);
  await pool.query('DELETE FROM vpn_servers WHERE id=$1',[server]);await pool.end();
 }
});
