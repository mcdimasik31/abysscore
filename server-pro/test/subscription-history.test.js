import {test} from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';
import {createPool} from '../src/db.js';
import {makeApp} from '../src/app.js';
import {prepareSubscription,applySubscription} from '../src/subscriptions.js';
test('subscription renews and upgrades without rotating activation key, owner history isolated',{skip:!process.env.DATABASE_URL},async()=>{
 const pool=createPool(),app=await makeApp(pool);
 const names=[1,2].map(n=>'renew_'+n+'_'+randomBytes(6).toString('hex'));
 const password='unique subscription password',users=[];
 const req=(method,url,payload,token)=>app.inject({method,url,...(payload?{payload}:{}),headers:token?{authorization:'Bearer '+token}:{}});
 try{
  for(const username of names){
   const response=await req('POST','/v1/auth/register',{username,password});assert.equal(response.statusCode,201);users.push(response.json());
  }
  const [owner,other]=users,id=owner.account.id;
  async function change(action,plan,days){
   const db=await pool.connect();
   try{
    await db.query('BEGIN');await db.query('SELECT id FROM accounts WHERE id=$1 FOR UPDATE',[id]);
    const c=await prepareSubscription(db,id,action,plan,days);
    if(!c.error)await applySubscription(db,id,other.account.id,c);
    await db.query('COMMIT');return c;
   }catch(e){await db.query('ROLLBACK');throw e;}finally{db.release();}
  }
  const start=await change('grant_subscription','standard',30);assert.equal(start.kind,'grant');
  const issued=await req('POST','/v1/access/key',{currentPassword:password},owner.accessToken);assert.equal(issued.statusCode,200);
  const hash=(await pool.query('SELECT key_hash FROM vpn_access_keys WHERE account_id=$1',[id])).rows[0].key_hash;
  const renewal=await change('grant_subscription','standard',30);assert.equal(renewal.kind,'renew');assert.equal(renewal.expiresAt-start.expiresAt,30*86400000);
  const upgrade=await change('grant_subscription','family',30);assert.equal(upgrade.kind,'upgrade');assert.equal(upgrade.expiresAt-renewal.expiresAt,30*86400000);
  assert.equal((await change('grant_subscription','standard',30)).error,'active_downgrade');
  assert.equal((await pool.query('SELECT key_hash FROM vpn_access_keys WHERE account_id=$1',[id])).rows[0].key_hash,hash);
  const sub=await req('GET','/v1/subscription',null,owner.accessToken);assert.equal(sub.json().effectiveLimit,10);
  assert.equal((await change('cancel_subscription')).kind,'cancel');
  const history=await req('GET','/v1/subscription/history',null,owner.accessToken);
  assert.deepEqual(history.json().events.map(x=>x.kind),['cancel','upgrade','renew','grant']);
  assert.equal((await req('GET','/v1/subscription/history',null,other.accessToken)).json().events.length,0);
  assert.equal((await req('GET','/v1/subscription',null,owner.accessToken)).json().effectiveLimit,0);
 }finally{await app.close();await pool.query('DELETE FROM accounts WHERE username=ANY($1::text[])',[names]);await pool.end();}
});

test('subscription history sorts numeric identity rather than its JSON string',{skip:!process.env.DATABASE_URL},async()=>{
 const pool=createPool(),app=await makeApp(pool);
 const username='history_'+randomBytes(6).toString('hex');
 try{
  const reg=await app.inject({method:'POST',url:'/v1/auth/register',payload:{username,password:'numeric sorting test password'}});
  assert.equal(reg.statusCode,201);
  const {account,accessToken}=reg.json();
  // Explicit IDs across digit boundaries; negative values avoid ordinary generated identities.
  // Randomized magnitude prevents collisions with other test workers.
  const base=BigInt('8'+randomBytes(4).toString('hex').split('').map(x=>parseInt(x,16)%10).join(''));
  const ids=[-base,-base*10n,-base*100n].map(String);
  for(const [i,id] of ids.entries()){
   await pool.query("INSERT INTO vpn_subscription_events(id,account_id,kind,plan_code,added_days) OVERRIDING SYSTEM VALUE VALUES($1,$2,'grant','standard',$3)",[id,account.id,i+1]);
  }
  const headers={authorization:'Bearer '+accessToken};
  const history=await app.inject({url:'/v1/subscription/history',headers});
  const center=await app.inject({url:'/v1/subscription/center',headers});
  assert.equal(history.statusCode,200);assert.equal(center.statusCode,200);
  assert.deepEqual(history.json().events.map(x=>x.id),ids);
  assert.deepEqual(center.json().events.map(x=>x.id),ids);
 }finally{await app.close();try{await pool.query('DELETE FROM accounts WHERE username=$1',[username]);}finally{await pool.end();}}
});
