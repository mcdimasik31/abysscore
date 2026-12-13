import {test} from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes,randomUUID} from 'node:crypto';
import {createPool} from '../src/db.js';
import {makeApp} from '../src/app.js';
test('subscription center combines bounded owner data without payment secrets',{skip:!process.env.DATABASE_URL},async()=>{
 const pool=createPool(),app=await makeApp(pool);
 const names=[0,1].map(n=>'center_'+n+'_'+randomBytes(6).toString('hex')),users=[],id=randomUUID(),reference='ci-'+randomBytes(16).toString('hex');
 const req=(method,url,payload,token)=>app.inject({method,url,...(payload?{payload}:{}),headers:token?{authorization:'Bearer '+token}:{}});
 try{
  for(const username of names){
   const response=await req('POST','/v1/auth/register',{username,password:'unique center test password'});assert.equal(response.statusCode,201);users.push(response.json());
  }
  const [owner,other]=users;
  await pool.query("INSERT INTO vpn_subscriptions(account_id,plan_code,expires_at) VALUES($1,'medium',now()+interval '30 days')",[owner.account.id]);
  await pool.query("INSERT INTO vpn_subscription_events(account_id,kind,plan_code,expires_at,added_days) VALUES($1,'grant','medium',now()+interval '30 days',30)",[owner.account.id]);
  await pool.query("INSERT INTO vpn_orders(id,account_id,plan_code,days,amount_minor,currency,status,expires_at,confirmed_at,payment_reference) VALUES($1,$2,'medium',30,10000,'RUB','confirmed',now()+interval '1 day',now(),$3)",[id,owner.account.id,reference]);
  const url='/v1/subscription/center';
  assert.equal((await req('GET',url)).statusCode,401);
  const response=await req('GET',url,null,owner.accessToken);assert.equal(response.statusCode,200);
  const data=response.json();
  assert.equal(data.subscription.effectiveLimit,10);
  assert.deepEqual(data.plans,(await req('GET','/v1/plans',null,owner.accessToken)).json().plans);
  assert.deepEqual(data.prices,(await req('GET','/v1/prices',null,owner.accessToken)).json().prices);
  assert.equal(data.events.length,1);assert.equal(data.events[0].kind,'grant');
  assert.equal(data.orders.length,1);assert.equal(data.orders[0].id,id);assert.ok(!response.body.includes(reference));
  const isolated=(await req('GET',url,null,other.accessToken)).json();
  assert.equal(isolated.subscription.effectiveLimit,0);assert.deepEqual(isolated.events,[]);assert.deepEqual(isolated.orders,[]);
 }finally{
  await app.close();await pool.query('DELETE FROM vpn_orders WHERE id=$1',[id]);await pool.query('DELETE FROM accounts WHERE username=ANY($1::text[])',[names]);await pool.end();
 }
});
