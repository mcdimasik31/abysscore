import {test} from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';
import {createPool} from '../src/db.js';
import {makeApp} from '../src/app.js';
test('one shared key, limits 5/10 and legacy MEDIUM, owner-only removal and expiry',{skip:!process.env.DATABASE_URL},async()=>{
 const pool=createPool(),app=await makeApp(pool),names=[1,2].map(n=>'access_'+n+'_'+randomBytes(6).toString('hex'));
 const password='unique access test password',users=[];
 const req=(method,url,payload,authorization)=>app.inject({method,url,...(payload?{payload}:{}),headers:authorization?{authorization}:{}});
 try{
  for(const username of names){
   const response=await req('POST','/v1/auth/register',{username,password});assert.equal(response.statusCode,201);users.push(response.json());
  }
  const [owner,other]=users,auth='Bearer '+owner.accessToken,otherAuth='Bearer '+other.accessToken,id=owner.account.id;
  const plans=(await req('GET','/v1/plans',null,auth)).json().plans;
  assert.deepEqual(plans.map(x=>[x.code,x.keyLimit]),[['standard',5],['family',10]]);
  assert.equal((await req('GET','/v1/subscription',null,auth)).json().effectiveLimit,0);
  assert.equal((await req('POST','/v1/access/key',{currentPassword:password},auth)).statusCode,409);
  await pool.query("INSERT INTO vpn_subscriptions(account_id,plan_code,expires_at) VALUES($1,'standard',now()+interval '1 day')",[id]);
  const issued=await req('POST','/v1/access/key',{currentPassword:password},auth);assert.equal(issued.statusCode,200);
  const accessKey=issued.json().accessKey;assert.match(accessKey,/^[A-Z0-9]{24}$/);
  const activate=secret=>req('POST','/v1/access/activate',{accessKey,deviceToken:secret,name:'Android'},auth);
  const secrets=Array.from({length:6},()=>randomBytes(32).toString('base64url'));
  const results=await Promise.all(secrets.slice(0,5).map(s=>activate(s)));
  for(const x of results)assert.equal(x.statusCode,201);
  assert.equal((await activate(secrets[5])).json().error,'device_limit');
  assert.equal((await activate(secrets[0])).json().deviceId,results[0].json().deviceId);
  const deviceId=results[0].json().deviceId,deviceAuth='Device '+secrets[0];
  assert.equal((await req('GET','/v1/access',null,deviceAuth)).statusCode,401);
  assert.equal((await req('DELETE','/v1/access/devices/'+deviceId,null,otherAuth)).statusCode,204);
  assert.equal((await req('GET','/v1/access/device',null,deviceAuth)).statusCode,200);
  assert.equal((await req('DELETE','/v1/access/devices/'+deviceId,null,auth)).statusCode,204);
  assert.equal((await req('GET','/v1/access/device',null,deviceAuth)).statusCode,401);
  assert.equal((await activate(secrets[5])).statusCode,201);
  await pool.query("UPDATE vpn_subscriptions SET plan_code='medium' WHERE account_id=$1",[id]);
  assert.equal((await req('GET','/v1/access',null,auth)).json().deviceLimit,10);
  await pool.query("UPDATE vpn_subscriptions SET plan_code='family' WHERE account_id=$1",[id]);
  assert.equal((await req('GET','/v1/access',null,auth)).json().deviceLimit,10);
  await pool.query("UPDATE vpn_subscriptions SET expires_at=now()-interval '1 second' WHERE account_id=$1",[id]);
  assert.equal((await req('GET','/v1/access/device',null,'Device '+secrets[1])).statusCode,401);
 }finally{await app.close();await pool.query('DELETE FROM accounts WHERE username=ANY($1::text[])',[names]);await pool.end();}
});
