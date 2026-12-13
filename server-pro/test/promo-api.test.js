import {test} from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes,randomUUID} from 'node:crypto';
import {createPool} from '../src/db.js';
import {makeApp} from '../src/app.js';
import {newToken,hashToken} from '../src/security.js';
import {configuredKey,seal,hotp} from '../src/totp.js';
test('admin promo issuance, atomic gift redemption, duplicate retry and trial restriction',{skip:!process.env.DATABASE_URL||!process.env.MFA_ENCRYPTION_KEY},async()=>{
 const pool=createPool(),app=await makeApp(pool);
 const names=[0,1,2,3].map(n=>'promo_'+n+'_'+randomBytes(6).toString('hex')),users=[],promoIds=[];
 const password='unique promotion password';
 const req=(method,url,payload,token)=>app.inject({method,url,...(payload?{payload}:{}),headers:token?{authorization:'Bearer '+token}:{}});
 try{
  for(const username of names){
   const response=await req('POST','/v1/auth/register',{username,password});assert.equal(response.statusCode,201);users.push(response.json());
  }
  const [admin,first,second,third]=users,seed=randomBytes(20);
  await pool.query("UPDATE accounts SET role='superadmin',mfa_secret=$1 WHERE id=$2",[seal(seed,configuredKey(),admin.account.id),admin.account.id]);
  const payload={kind:'gift',planCode:'medium',days:30,maxUses:1,validDays:30,reason:'CI gift',currentPassword:password,otp:hotp(seed,Math.floor(Date.now()/30000))};
  assert.equal((await req('POST','/v1/admin/promotions',payload,first.accessToken)).statusCode,403);
  const created=await req('POST','/v1/admin/promotions',payload,admin.accessToken);
  assert.equal(created.statusCode,201);promoIds.push(created.json().id);
  const code=created.json().code;
  const redeem=(user,code)=>req('POST','/v1/subscription/redeem',{code},user.accessToken);
  const responses=await Promise.all([redeem(first,code),redeem(second,code)]);
  assert.deepEqual(responses.map(r=>r.statusCode).sort(),[200,409]);
  const winner=responses[0].statusCode===200?first:second;
  assert.equal((await redeem(winner,code)).json().alreadyRedeemed,true);
  assert.equal((await pool.query('SELECT uses FROM vpn_promotions WHERE id=$1',[promoIds[0]])).rows[0].uses,1);
  const history=await req('GET','/v1/subscription/history',null,winner.accessToken);
  assert.equal(history.json().events.length,1);assert.equal(history.json().events[0].source,'gift');
  async function trial(){
   const id=randomUUID(),secret=newToken();promoIds.push(id);
   await pool.query("INSERT INTO vpn_promotions(id,code_hash,kind,plan_code,days,max_uses,expires_at) VALUES($1,$2,'trial','standard',3,10,now()+interval '1 day')",[id,hashToken(secret)]);
   return 'ACG-'+secret;
  }
  assert.equal((await redeem(third,await trial())).statusCode,200);
  assert.equal((await redeem(third,await trial())).json().error,'trial_unavailable');
  const list=await req('GET','/v1/admin/promotions',null,admin.accessToken);
  assert.equal(list.statusCode,200);assert.ok(list.json().promotions.every(x=>x.code===undefined&&x.code_hash===undefined));
 }finally{
  await app.close();await pool.query('DELETE FROM accounts WHERE username=ANY($1::text[])',[names]);
  await pool.query('DELETE FROM admin_audit WHERE target_id=ANY($1::uuid[])',[promoIds]);
  await pool.query('DELETE FROM vpn_promotions WHERE id=ANY($1::uuid[])',[promoIds]);await pool.end();
 }
});
