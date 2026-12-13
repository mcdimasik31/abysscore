import {test} from 'node:test';
import assert from 'node:assert/strict';
import {randomUUID,randomBytes} from 'node:crypto';
import {readFile,readdir} from 'node:fs/promises';
import {createPool} from '../src/db.js';
import {makeApp} from '../src/app.js';
import {prepareSubscription,applySubscription} from '../src/subscriptions.js';
const expected=[[7,9000,18000],[14,15000,30000],[30,29000,49000],[60,49000,69000],[90,69000,89000],[180,119000,159000],[360,239000,319000]];
test('migration 024 upgrades legacy data once and preserves active grants and manual price changes',{skip:!process.env.DATABASE_URL},async()=>{
 const pool=createPool(),db=await pool.connect(),schema='catalog_'+randomBytes(8).toString('hex');
 const old=randomUUID(),medium=randomUUID(),fresh=randomUUID(),order=randomUUID(),promo=randomUUID();
 const dir=new URL('../db/',import.meta.url);
 try{
  await db.query('BEGIN');
  await db.query('CREATE SCHEMA '+schema);
  await db.query('SET LOCAL search_path TO '+schema);
  const files=(await readdir(dir)).filter(x=>/^\d{3}_.*\.sql$/.test(x)).sort();
  const prior=files.filter(x=>x.startsWith('0')&&Number(x.slice(0,3))<24);
  for(const name of prior)await db.query(await readFile(new URL(name,dir),'utf8'));
  await db.query("INSERT INTO accounts(id,username,password_hash) VALUES($1,'old_family','fixture'),($2,'old_medium','fixture'),($3,'fresh_user','fixture')",[old,medium,fresh]);
  await db.query("INSERT INTO vpn_subscriptions(account_id,plan_code,expires_at) VALUES($1,'family',now()+interval '30 days'),($2,'medium',now()+interval '30 days')",[old,medium]);
  await db.query("INSERT INTO vpn_access_keys(account_id,key_hash) VALUES($1,$2)",[old,'a'.repeat(64)]);
  for(let i=0;i<15;i++)await db.query("INSERT INTO vpn_access_devices(id,account_id,token_hash,name) VALUES($1,$2,$3,'fixture')",[randomUUID(),old,randomBytes(32).toString('hex')]);
  await db.query("INSERT INTO vpn_prices(plan_code,days,amount_minor,currency) VALUES('family',365,100,'RUB')");
  await db.query("INSERT INTO vpn_orders(id,account_id,plan_code,days,amount_minor,currency,expires_at) VALUES($1,$2,'family',365,100,'RUB',now()+interval '1 day')",[order,fresh]);
  await db.query("INSERT INTO vpn_promotions(id,code_hash,kind,plan_code,days,max_uses,expires_at) VALUES($1,$2,'gift','family',30,1,now()+interval '1 day')",[promo,'b'.repeat(64)]);
  const migration=await readFile(new URL('024_subscription_catalog.sql',dir),'utf8');
  await db.query(migration);
  const lifetimeMigration=await readFile(new URL('025_lifetime_subscriptions.sql',dir),'utf8');
  await db.query(lifetimeMigration);
  const keyMigration=await readFile(new URL('026_access_key_format.sql',dir),'utf8');
  await db.query(keyMigration);
  const inviteMigration=await readFile(new URL('027_device_invitations.sql',dir),'utf8');
  await db.query(inviteMigration);
  const entitlement=async id=>(await db.query('SELECT plan_code,effective_limit FROM vpn_entitlements WHERE account_id=$1',[id])).rows[0];
  assert.deepEqual(await entitlement(old),{plan_code:'family',effective_limit:20});
  assert.deepEqual(await entitlement(medium),{plan_code:'medium',effective_limit:10});
  assert.equal((await db.query('SELECT count(*)::int AS n FROM vpn_access_devices WHERE account_id=$1',[old])).rows[0].n,15);
  assert.deepEqual((await db.query('SELECT key_hash,key_version FROM vpn_access_keys WHERE account_id=$1',[old])).rows[0],{key_hash:'a'.repeat(64),key_version:1});
  assert.equal((await db.query('SELECT legacy_device_limit FROM vpn_orders WHERE id=$1',[order])).rows[0].legacy_device_limit,20);
  assert.equal((await db.query('SELECT legacy_device_limit FROM vpn_promotions WHERE id=$1',[promo])).rows[0].legacy_device_limit,20);
  assert.equal((await db.query("SELECT enabled FROM vpn_prices WHERE plan_code='family' AND days=365")).rows[0].enabled,false);
  const renewal=await prepareSubscription(db,old,'grant_subscription','family',30);
  assert.equal(renewal.legacyDeviceLimit,20);await applySubscription(db,old,null,renewal);
  assert.equal((await entitlement(old)).effective_limit,20);
  const grant=await prepareSubscription(db,fresh,'grant_subscription','family',30);
  assert.equal(grant.legacyDeviceLimit,null);await applySubscription(db,fresh,null,grant);
  assert.equal((await entitlement(fresh)).effective_limit,10);
  assert.equal((await prepareSubscription(db,fresh,'grant_subscription','medium',30)).error,'plan_unavailable');
  await db.query("UPDATE vpn_prices SET amount_minor=29900 WHERE plan_code='standard' AND days=30");
  for(const name of prior)await db.query(await readFile(new URL(name,dir),'utf8'));
  await db.query(migration);
  await db.query(lifetimeMigration);
  assert.equal((await db.query("SELECT amount_minor FROM vpn_prices WHERE plan_code='standard' AND days=30")).rows[0].amount_minor,29900);
  assert.equal((await entitlement(old)).effective_limit,20);assert.equal((await entitlement(fresh)).effective_limit,10);
  assert.equal((await db.query('SELECT count(*)::int AS n FROM vpn_catalog_migrations')).rows[0].n,1);
  // Expiry removes legacy entitlement; regrant cannot silently truncate existing devices.
  await db.query("UPDATE vpn_subscriptions SET expires_at=now()-interval '1 second' WHERE account_id=$1",[old]);
  assert.deepEqual(await entitlement(old),{plan_code:'none',effective_limit:0});
  assert.equal((await prepareSubscription(db,old,'grant_subscription','family',30)).error,'limit_below_usage');
  const promised=(await db.query('SELECT * FROM vpn_orders WHERE id=$1',[order])).rows[0];
  const oldOrderGrant=await prepareSubscription(db,fresh,'grant_subscription',promised.plan_code,promised.days,{allowLegacy:true,legacyDeviceLimit:promised.legacy_device_limit});
  assert.equal(oldOrderGrant.legacyDeviceLimit,20);
  await applySubscription(db,fresh,null,oldOrderGrant,'manual_payment');
  assert.equal((await entitlement(fresh)).effective_limit,20);
  const permanent=await prepareSubscription(db,medium,'grant_subscription','family',undefined,{lifetime:true});
  assert.equal(permanent.lifetime,true);await applySubscription(db,medium,old,permanent);
  for(const name of prior)await db.query(await readFile(new URL(name,dir),'utf8'));
  await db.query(migration);await db.query(lifetimeMigration);await db.query(keyMigration);await db.query(inviteMigration);
  const preserved=(await db.query('SELECT lifetime,expires_at FROM vpn_subscriptions WHERE account_id=$1',[medium])).rows[0];
  assert.deepEqual(preserved,{lifetime:true,expires_at:null});
  assert.equal((await entitlement(medium)).effective_limit,10);
 }finally{await db.query('ROLLBACK');db.release();await pool.end();}
});

test('public catalog has two plans and fourteen prices, new orders validate terms and price',{skip:!process.env.DATABASE_URL},async()=>{
 const pool=createPool(),app=await makeApp(pool),username='catalog_'+randomBytes(6).toString('hex');
 let accountId;
 try{
  const reg=await app.inject({method:'POST',url:'/v1/auth/register',payload:{username,password:'catalog fixture password'}});
  assert.equal(reg.statusCode,201);accountId=reg.json().account.id;
  const headers={authorization:'Bearer '+reg.json().accessToken};
  const get=async url=>(await app.inject({url,headers})).json();
  const plans=(await get('/v1/plans')).plans;
  assert.deepEqual(plans.map(x=>[x.code,x.title,x.keyLimit]),[['standard','STANDART',5],['family','FAMILY',10]]);
  const prices=(await get('/v1/prices')).prices;
  assert.equal(prices.length,14);
  for(const [days,s,f] of expected){
   assert.equal(prices.find(x=>x.planCode==='standard'&&x.days===days)?.amountMinor,s);
   assert.equal(prices.find(x=>x.planCode==='family'&&x.days===days)?.amountMinor,f);
  }
  const center=await get('/v1/subscription/center');assert.deepEqual(center.plans,plans);assert.deepEqual(center.prices,prices);
  const post=payload=>app.inject({method:'POST',url:'/v1/orders',headers,payload});
  const quote={planCode:'standard',days:7,amountMinor:9000,currency:'RUB'};
  assert.equal((await post({...quote,days:365})).statusCode,400);
  assert.equal((await post({...quote,planCode:'medium'})).statusCode,400);
  assert.equal((await post({...quote,amountMinor:1})).json().error,'price_changed');
  const created=await post(quote);assert.equal(created.statusCode,201);
  assert.equal(created.json().order.amountMinor,9000);assert.equal(created.json().order.days,7);
  assert.equal((await get('/v1/subscription')).effectiveLimit,0);
 }finally{await app.close();if(accountId)await pool.query('DELETE FROM vpn_orders WHERE account_id=$1',[accountId]);await pool.query('DELETE FROM accounts WHERE username=$1',[username]);await pool.end();}
});
