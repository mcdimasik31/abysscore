import {test} from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';
import {createPool} from '../src/db.js';
import {makeApp} from '../src/app.js';
import {passwordOnlyMode} from '../src/auth-policy.js';
test('password-only is explicit and off by default',()=>{
 assert.equal(passwordOnlyMode({}),false);
 assert.equal(passwordOnlyMode({ABYSSCORE_PASSWORD_ONLY:'true'}),true);
 assert.throws(()=>passwordOnlyMode({ABYSSCORE_PASSWORD_ONLY:'yes'}));
});
test('opt-in test mode disables enrollment, requires role and current password without OTP',{skip:!process.env.DATABASE_URL},async()=>{
 const original=process.env.ABYSSCORE_PASSWORD_ONLY;
 process.env.ABYSSCORE_PASSWORD_ONLY='true';
 const pool=createPool();let app;
 const names=[0,1].map(i=>'policy_'+i+'_'+randomBytes(6).toString('hex'));
 const password='unique policy test password';
 try{
  app=await makeApp(pool);
  const register=async username=>{
   const r=await app.inject({method:'POST',url:'/v1/auth/register',payload:{username,password}});
   assert.equal(r.statusCode,201);return r.json();
  };
  const [actor,target]=[await register(names[0]),await register(names[1])];
  assert.equal(actor.account.mfaSetupAllowed,false);
  assert.equal(actor.account.adminMfaRequired,false);
  const headers={authorization:'Bearer '+actor.accessToken};
  const get=url=>app.inject({url,headers});
  const post=(url,payload)=>app.inject({method:'POST',url,headers,payload});
  assert.equal((await post('/v1/security/mfa/setup',{currentPassword:password})).statusCode,403);
  assert.equal((await get('/v1/admin/overview')).statusCode,403);
  // Fixture role only; real operator bootstrap remains a separate CLI.
  await pool.query("UPDATE accounts SET role='superadmin' WHERE id=$1",[actor.account.id]);
  assert.equal((await get('/v1/admin/overview')).statusCode,200);
  const url='/v1/admin/accounts/'+target.account.id+'/action';
  const payload={action:'grant_subscription',reason:'CI test grant',currentPassword:password,planCode:'standard',days:1};
  assert.equal((await post(url,{...payload,currentPassword:'incorrect policy password'})).statusCode,403);
  assert.equal((await post(url,payload)).statusCode,200);
  assert.equal((await post(url,{action:'grant_admin',reason:'CI test role',currentPassword:password})).statusCode,200);
  assert.equal((await pool.query('SELECT role FROM accounts WHERE id=$1',[target.account.id])).rows[0].role,'admin');
 }finally{
  if(app)await app.close();
  try{await pool.query("DELETE FROM admin_audit WHERE actor_id IN (SELECT id FROM accounts WHERE username=ANY($1::text[])) OR target_id IN (SELECT id FROM accounts WHERE username=ANY($1::text[]))",[names]);await pool.query('DELETE FROM accounts WHERE username=ANY($1::text[])',[names]);}
  finally{await pool.end();if(original===undefined)delete process.env.ABYSSCORE_PASSWORD_ONLY;else process.env.ABYSSCORE_PASSWORD_ONLY=original;}
 }
});
