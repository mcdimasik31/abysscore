import {test} from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';
import {createPool} from '../src/db.js';
import {makeApp} from '../src/app.js';

test('lifetime is explicit, admin-only, auditable and revocable; finite purchase cannot replace it',{skip:!process.env.DATABASE_URL},async()=>{
 const original=process.env.ABYSSCORE_PASSWORD_ONLY;
 process.env.ABYSSCORE_PASSWORD_ONLY='true';
 const pool=createPool();let app;
 const names=[0,1,2].map(n=>'life_'+n+'_'+randomBytes(6).toString('hex'));
 const password='unique lifetime fixture password';
 try{
  app=await makeApp(pool);
  const register=async username=>{
   const r=await app.inject({method:'POST',url:'/v1/auth/register',payload:{username,password}});
   assert.equal(r.statusCode,201);return r.json();
  };
  const [admin,user,other]=[await register(names[0]),await register(names[1]),await register(names[2])];
  await pool.query("UPDATE accounts SET role='superadmin' WHERE id=$1",[admin.account.id]);
  const req=(method,url,who,payload)=>app.inject({method,url,headers:{authorization:'Bearer '+who.accessToken},...(payload?{payload}:{})});
  const url='/v1/admin/accounts/'+user.account.id+'/action';
  const grant={action:'grant_subscription',reason:'CI lifetime grant',currentPassword:password,planCode:'standard',lifetime:true};
  assert.equal((await req('POST',url,other,grant)).statusCode,403);
  assert.equal((await req('POST',url,admin,{...grant,days:30})).statusCode,400);
  assert.equal((await req('POST',url,admin,grant)).statusCode,200);
  const sub=async()=> (await req('GET','/v1/subscription',user)).json();
  assert.equal((await sub()).lifetime,true);assert.equal((await sub()).expiresAt,null);
  assert.equal((await sub()).effectiveLimit,5);assert.equal((await sub()).daysRemaining,null);
  const center=(await req('GET','/v1/subscription/center',user)).json();
  assert.equal(center.subscription.lifetime,true);assert.equal(center.subscription.daysRemaining,null);
  assert.ok(center.prices.every(x=>Number.isInteger(x.days)&&x.days>0));
  const history=async()=> (await req('GET','/v1/subscription/history',user)).json().events;
  assert.equal((await history())[0].lifetime,true);assert.equal((await history())[0].addedDays,null);
  assert.equal((await req('POST','/v1/orders',user,{planCode:'standard',days:30,amountMinor:29000,currency:'RUB'})).json().error,'lifetime_subscription_active');
  assert.equal((await req('POST','/v1/orders',other,{planCode:'standard',lifetime:true,amountMinor:29000,currency:'RUB'})).statusCode,400);
  const finite={...grant,lifetime:false,days:30};
  assert.equal((await req('POST',url,admin,finite)).json().error,'lifetime_subscription_active');
  assert.equal((await req('POST',url,admin,{...grant,planCode:'family'})).statusCode,200);
  assert.equal((await sub()).effectiveLimit,10);
  const issued=await req('POST','/v1/access/key',user,{currentPassword:password});
  assert.equal(issued.statusCode,200);
  const secret=randomBytes(32).toString('base64url');
  const activate=await app.inject({method:'POST',url:'/v1/access/activate',headers:{authorization:'Bearer '+user.accessToken},payload:{accessKey:issued.json().accessKey,deviceToken:secret,name:'fixture'}});
  assert.equal(activate.statusCode,201);
  const device=()=>app.inject({url:'/v1/access/device',headers:{authorization:'Device '+secret}});
  assert.equal((await device()).json().lifetime,true);
  assert.equal((await req('POST',url,admin,{action:'cancel_subscription',reason:'CI lifetime cancellation',currentPassword:password})).statusCode,200);
  assert.equal((await sub()).lifetime,false);assert.equal((await sub()).effectiveLimit,0);
  assert.equal((await device()).statusCode,401);
  const events=await history();assert.equal(events[0].kind,'cancel');assert.equal(events[0].previousLifetime,true);
  assert.equal((await req('POST',url,admin,finite)).statusCode,200);
  assert.equal((await sub()).lifetime,false);assert.ok((await sub()).expiresAt);
 }finally{
  if(app)await app.close();
  try{await pool.query("DELETE FROM admin_audit WHERE actor_id IN (SELECT id FROM accounts WHERE username=ANY($1::text[])) OR target_id IN (SELECT id FROM accounts WHERE username=ANY($1::text[]))",[names]);await pool.query('DELETE FROM accounts WHERE username=ANY($1::text[])',[names]);}
  finally{await pool.end();if(original===undefined)delete process.env.ABYSSCORE_PASSWORD_ONLY;else process.env.ABYSSCORE_PASSWORD_ONLY=original;}
 }
});
