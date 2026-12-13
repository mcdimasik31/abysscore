import {test} from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes,randomUUID} from 'node:crypto';
import {createPool} from '../src/db.js';
import {makeApp} from './fixtures/legacy-app.js';
import {configuredKey,seal,hotp} from '../src/totp.js';
test('individual key revocation, per-account limit and audit',{skip:!process.env.DATABASE_URL||!process.env.MFA_ENCRYPTION_KEY},async()=>{
 const pool=createPool(),app=await makeApp(pool);
 const names=[1,2,3].map(n=>'limit_'+n+'_'+randomBytes(6).toString('hex'));
 const password='unique admin limit password',server=randomUUID(),ids=[];
 const req=(method,url,payload,token)=>app.inject({method,url,...(payload?{payload}:{}),headers:token?{authorization:'Bearer '+token}:{}});
 try{
  const users=[];
  for(const username of names){
   const response=await req('POST','/v1/auth/register',{username,password});assert.equal(response.statusCode,201);
   users.push(response.json());ids.push(response.json().account.id);
  }
  const [admin,superadmin,target]=users,seed=randomBytes(20),seedA=randomBytes(20);
  await pool.query("UPDATE accounts SET role='admin',mfa_secret=$1 WHERE id=$2",[seal(seedA,configuredKey(),ids[0]),ids[0]]);
  await pool.query("UPDATE accounts SET role='superadmin',mfa_secret=$1 WHERE id=$2",[seal(seed,configuredKey(),ids[1]),ids[1]]);
  await pool.query("INSERT INTO vpn_servers(id,name,country_code,city,protocol,enabled,accepting_requests) VALUES($1,'CI','DE','Test','WireGuard',true,true)",[server]);
  const enroll=()=>req('POST','/v1/vpn/requests',{serverId:server,publicKey:randomBytes(32).toString('base64'),deviceName:'CI'},target.accessToken);
  const first=await enroll();assert.equal(first.statusCode,201);
  const id=first.json().id,url='/v1/admin/accounts/'+ids[2]+'/action';
  const base={reason:'CI verification',currentPassword:password};
  const step=Math.floor(Date.now()/30000);
  const limit={...base,action:'set_vpn_limit',limit:1,otp:hotp(seed,step)};
  assert.equal((await req('POST',url,{...limit,otp:hotp(seedA,step)},admin.accessToken)).statusCode,403);
  assert.equal((await req('POST',url,{...limit,limit:0},superadmin.accessToken)).json().error,'limit_below_usage');
  assert.equal((await req('POST',url,limit,superadmin.accessToken)).statusCode,200);
  assert.equal((await enroll()).json().error,'request_limit');
  const list=await req('GET','/v1/admin/accounts/'+ids[2]+'/vpn',null,admin.accessToken);
  assert.equal(list.statusCode,200);assert.equal(list.json().keys[0].id,id);assert.equal(list.json().keys[0].publicKey,undefined);
  assert.equal((await req('POST',url,{...base,action:'revoke_vpn_key',requestId:id,otp:hotp(seedA,step)},admin.accessToken)).statusCode,200);
  assert.equal((await req('GET','/v1/me',null,target.accessToken)).statusCode,200);
  assert.equal((await enroll()).statusCode,201);
  const audit=(await req('GET','/v1/admin/audit',null,superadmin.accessToken)).json().events;
  assert.ok(audit.some(e=>e.targetId===ids[2]&&e.action==='set_vpn_limit'&&e.details.limit===1));
  assert.ok(audit.some(e=>e.targetId===ids[2]&&e.action==='revoke_vpn_key'&&e.details.requestId===id));
 }finally{await app.close();await pool.query('DELETE FROM admin_audit WHERE target_id=ANY($1::uuid[])',[ids]);await pool.query('DELETE FROM accounts WHERE username=ANY($1::text[])',[names]);await pool.query('DELETE FROM vpn_servers WHERE id=$1',[server]);await pool.end();}
});
