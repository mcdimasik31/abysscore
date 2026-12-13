import {test} from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';
import {createPool} from '../src/db.js';
import {makeApp} from '../src/app.js';
import {configuredKey,seal,hotp} from '../src/totp.js';
test('order quote, owner isolation, manual confirmation and duplicate prevention',{skip:!process.env.DATABASE_URL||!process.env.MFA_ENCRYPTION_KEY},async()=>{
 const pool=createPool(),app=await makeApp(pool),names=[0,1,2].map(n=>'order_'+n+'_'+randomBytes(6).toString('hex')),users=[],orders=[];
 const password='unique payment test password',seed=randomBytes(20);
 const req=(method,url,payload,token)=>app.inject({method,url,...(payload?{payload}:{}),headers:token?{authorization:'Bearer '+token}:{}});
 try{
  for(const username of names){
   const response=await req('POST','/v1/auth/register',{username,password});assert.equal(response.statusCode,201);users.push(response.json());
  }
  const [admin,owner,other]=users;
  await pool.query("UPDATE accounts SET role='superadmin',mfa_secret=$1 WHERE id=$2",[seal(seed,configuredKey(),admin.account.id),admin.account.id]);
  const quote={planCode:'standard',days:30,amountMinor:12345,currency:'RUB'};
  await pool.query("INSERT INTO vpn_prices(plan_code,days,amount_minor,currency) VALUES('standard',30,12345,'RUB') ON CONFLICT(plan_code,days) DO UPDATE SET amount_minor=12345,enabled=true");
  const create=(user,data=quote)=>req('POST','/v1/orders',data,user.accessToken);
  assert.equal((await create(owner,{...quote,amountMinor:1})).json().error,'price_changed');
  const order=await create(owner);assert.equal(order.statusCode,201);const id=order.json().order.id;orders.push(id);
  assert.equal((await create(owner)).json().order.id,id);
  assert.equal((await req('GET','/v1/orders',null,other.accessToken)).json().orders.length,0);
  assert.equal((await req('POST','/v1/orders/'+id+'/cancel',null,other.accessToken)).statusCode,409);
  assert.equal((await req('GET','/v1/subscription',null,owner.accessToken)).json().effectiveLimit,0);
  const url='/v1/admin/orders/'+id+'/confirm',ref='ci-'+randomBytes(16).toString('hex'),step=Math.floor(Date.now()/30000);
  const body={amountMinor:12345,currency:'RUB',paymentReference:ref,currentPassword:password,otp:hotp(seed,step),reason:'CI external receipt'};
  assert.equal((await req('POST',url,body,owner.accessToken)).statusCode,403);
  assert.equal((await req('POST',url,{...body,amountMinor:1},admin.accessToken)).json().error,'payment_amount_mismatch');
  assert.equal((await req('POST',url,body,admin.accessToken)).statusCode,200);
  assert.equal((await req('GET','/v1/subscription',null,owner.accessToken)).json().effectiveLimit,5);
  const second=await create(other);assert.equal(second.statusCode,201);orders.push(second.json().order.id);
  assert.equal((await req('POST','/v1/admin/orders/'+orders[1]+'/confirm',{...body,otp:hotp(seed,step+1)},admin.accessToken)).json().error,'payment_reference_used');
  assert.equal((await req('POST',url,{...body,otp:hotp(seed,step+1)},admin.accessToken)).json().alreadyConfirmed,true);
  const hist=(await req('GET','/v1/subscription/history',null,owner.accessToken)).json().events;
  assert.equal(hist.length,1);assert.equal(hist[0].source,'manual_payment');
 }finally{
  await app.close();await pool.query('DELETE FROM admin_audit WHERE target_id=ANY($1::uuid[])',[orders]);
  await pool.query('DELETE FROM vpn_orders WHERE id=ANY($1::uuid[])',[orders]);
  await pool.query("UPDATE vpn_prices SET amount_minor=29000,enabled=true WHERE plan_code='standard' AND days=30");
  await pool.query('DELETE FROM accounts WHERE username=ANY($1::text[])',[names]);await pool.end();
 }
});
