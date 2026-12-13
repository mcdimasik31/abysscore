import {test} from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';
import {createPool} from '../src/db.js';
import {makeApp} from '../src/app.js';
import {configuredKey,seal,hotp} from '../src/totp.js';
test('admin authorization, step-up block, audit and session revocation',{skip:!process.env.DATABASE_URL||!process.env.MFA_ENCRYPTION_KEY},async()=>{
 const pool=createPool(),app=await makeApp(pool);
 const names=[1,2,3].map(n=>'adm_'+n+'_'+randomBytes(6).toString('hex'));
 const password='unique admin test password';
 const req=(method,url,payload,token)=>app.inject({method,url,...(payload?{payload}:{}),headers:token?{authorization:'Bearer '+token}:{}});
 const ids=[];
 try{
  const users=[];
  for(const username of names){
   const response=await req('POST','/v1/auth/register',{username,password});assert.equal(response.statusCode,201);
   users.push(response.json());ids.push(response.json().account.id);
  }
  const [admin,target,other]=users;
  assert.equal((await req('GET','/v1/admin/overview',null,target.accessToken)).statusCode,403);
  const seed=randomBytes(20);
  await pool.query("UPDATE accounts SET role='admin',mfa_secret=$1 WHERE id=$2",[seal(seed,configuredKey(),ids[0]),ids[0]]);
  await pool.query("UPDATE accounts SET role='admin' WHERE id=$1",[ids[2]]);
  const forbidden=await req('GET','/v1/admin/overview',null,other.accessToken);
  assert.equal(forbidden.json().error,'admin_mfa_required');
  assert.equal((await req('GET','/v1/admin/overview',null,admin.accessToken)).statusCode,200);
  const action=id=>'/v1/admin/accounts/'+id+'/action';
  const otp=hotp(seed,Math.floor(Date.now()/30000));
  const body={action:'block',reason:'CI verification',currentPassword:password,otp};
  assert.equal((await req('POST',action(ids[2]),body,admin.accessToken)).statusCode,403);
  assert.equal((await req('POST',action(ids[1]),{...body,currentPassword:'incorrect test password'},admin.accessToken)).statusCode,403);
  const done=await req('POST',action(ids[1]),body,admin.accessToken);assert.equal(done.statusCode,200);
  assert.equal((await req('GET','/v1/me',null,target.accessToken)).statusCode,401);
  assert.equal((await req('POST','/v1/auth/refresh',{refreshToken:target.refreshToken})).statusCode,401);
  const events=(await req('GET','/v1/admin/audit',null,admin.accessToken)).json().events;
  assert.ok(events.some(e=>e.targetId===ids[1]&&e.action==='block'));
  const replay=await req('POST',action(ids[1]),{...body,action:'unblock'},admin.accessToken);
  assert.equal(replay.statusCode,403);assert.equal(replay.json().error,'invalid_otp');
  const list=(await req('GET','/v1/admin/accounts?q='+names[1],null,admin.accessToken)).json().accounts;
  assert.equal(list.length,1);assert.equal(list[0].disabled,true);assert.equal(list[0].password_hash,undefined);
 }finally{await app.close();await pool.query('DELETE FROM admin_audit WHERE target_id=ANY($1::uuid[])',[ids]);await pool.query('DELETE FROM accounts WHERE username=ANY($1::text[])',[names]);await pool.end();}
});
