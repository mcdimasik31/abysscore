import {test} from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes,randomUUID} from 'node:crypto';
import {createPool} from '../src/db.js';
import {makeApp} from '../src/app.js';
import {hashToken,newToken} from '../src/security.js';
import {configuredKey,seal,hotp} from '../src/totp.js';
test('node rotation rejects old credentials, keeps new secret out of audit, A+ journal only',{skip:!process.env.DATABASE_URL||!process.env.MFA_ENCRYPTION_KEY},async()=>{
 const pool=createPool(),app=await makeApp(pool);
 const names=[0,1].map(n=>'guard_'+n+'_'+randomBytes(6).toString('hex')),users=[];
 const password='unique guard test password',seed=randomBytes(20),id=randomUUID(),oldToken=newToken(),publicKey=randomBytes(32).toString('base64');
 const req=(method,url,payload,authorization,remoteAddress)=>app.inject({method,url,...(payload?{payload}:{}),headers:authorization?{authorization}:{},...(remoteAddress?{remoteAddress}:{})});
 try{
  for(const username of names){
   const res=await req('POST','/v1/auth/register',{username,password});assert.equal(res.statusCode,201);users.push(res.json());
  }
  const [admin,superadmin]=users,a='Bearer '+admin.accessToken,s='Bearer '+superadmin.accessToken;
  await pool.query("UPDATE accounts SET role='admin',mfa_secret=$1 WHERE id=$2",[seal(randomBytes(20),configuredKey(),admin.account.id),admin.account.id]);
  await pool.query("UPDATE accounts SET role='superadmin',mfa_secret=$1 WHERE id=$2",[seal(seed,configuredKey(),superadmin.account.id),superadmin.account.id]);
  await pool.query("INSERT INTO vpn_servers(id,name,country_code,city,protocol,enabled,accepting_requests) VALUES($1,'CI','DE','Test','WireGuard',true,false)",[id]);
  await pool.query("INSERT INTO vpn_nodes(server_id,token_hash,interface_name,server_public_key,pool_prefix,capacity) VALUES($1,$2,'abyss0',$3,'10.92.4',4)",[id,hashToken(oldToken),publicKey]);
  const beat=token=>req('POST','/v1/agent/heartbeat',{interfaceName:'abyss0',publicKey,healthy:true,version:'test',peerCount:0},'Node '+token);
  assert.equal((await beat(oldToken)).statusCode,200);
  const url='/v1/admin/nodes/'+id+'/action',payload={action:'node_rotate_token',reason:'CI rotate token',currentPassword:password,otp:hotp(seed,Math.floor(Date.now()/30000))};
  assert.equal((await req('POST',url,payload,a)).statusCode,403);
  const res=await req('POST',url,payload,s);assert.equal(res.statusCode,200);
  const token=res.json().nodeToken;assert.match(token,/^[A-Za-z0-9_-]{43}$/);assert.notEqual(token,oldToken);
  assert.equal((await beat(oldToken)).statusCode,401);assert.equal((await beat(token)).statusCode,200);
  const journal=await req('GET','/v1/admin/security',null,s);assert.equal(journal.statusCode,200);
  assert.ok(journal.json().totals.some(x=>x.category==='node'&&x.outcome==='unauthorized'));
  assert.ok(!journal.body.includes(token));assert.equal((await req('GET','/v1/admin/security',null,a)).statusCode,403);
  const infra=await req('GET','/v1/admin/infrastructure',null,s);assert.equal(infra.statusCode,200);assert.equal(infra.json().database.ready,true);assert.ok(infra.json().nodes.enabled>=1);assert.ok(!infra.body.includes(token));
  assert.equal((await req('GET','/v1/admin/infrastructure',null,a)).statusCode,403);
  const audit=await pool.query('SELECT action,details,reason FROM admin_audit WHERE target_id=$1',[id]);
  assert.equal(audit.rows[0].action,'node_rotate_token');assert.ok(!JSON.stringify(audit.rows).includes(token));
  // IP rotation cannot bypass the username attempt budget.
  const unknown='unknown_'+randomBytes(6).toString('hex');
  for(let i=1;i<=13;i++){
   const login=await req('POST','/v1/auth/login',{username:unknown,password},null,'192.0.2.'+i);
   assert.equal(login.statusCode,i===13?429:401);
  }
 }finally{
  await app.close();await pool.query('DELETE FROM admin_audit WHERE target_id=$1',[id]);
  await pool.query('DELETE FROM vpn_servers WHERE id=$1',[id]);
  await pool.query('DELETE FROM accounts WHERE username=ANY($1::text[])',[names]);await pool.end();
 }
});
