import test from 'node:test';
import assert from 'node:assert/strict';
import {randomUUID,randomBytes} from 'node:crypto';
import {readFile,readdir} from 'node:fs/promises';
import {createRequire} from 'node:module';
import {maintain,options} from './maintain-server-pro-accounts.mjs';

test('Exact distinct usernames and a seven-day term are mandatory',()=>{
 assert.throws(()=>options({removeUser:'owner',adminUser:'owner',familyDays:7}));
 assert.throws(()=>options({removeUser:'owner%',adminUser:'target',familyDays:7}));
 assert.throws(()=>options({removeUser:'owner',adminUser:'target',familyDays:360}));
 assert.throws(()=>options({removeUser:'owner',adminUser:'target',familyDays:7,apply:true}));
 assert.equal(options({removeUser:'owner',adminUser:'target',familyDays:7}).apply,false);
});

const enabled=process.env.GITHUB_ACTIONS==='true'&&!!process.env.MAINTENANCE_CI_DATABASE_URL;
test('Operator transition against real PostgreSQL 17 and schema 027',{skip:!enabled},async t=>{
 const require=createRequire(new URL('../server-pro/package.json',import.meta.url));
 const pg=require('pg');
 const pool=new pg.Pool({connectionString:process.env.MAINTENANCE_CI_DATABASE_URL,max:3});
 const dependencies=await import('../server-pro/src/subscriptions.js');
 const deps={...dependencies,passwordOnly:true,emailSecret:'synthetic-fixture-only'};
 const database=new URL(process.env.MAINTENANCE_CI_DATABASE_URL).pathname;
 assert.equal(database,'/maintenance_ci');
 const db=await pool.connect();
 try{
  await db.query('BEGIN');
  const root=new URL('../server-pro/db/',import.meta.url);
  for(const name of (await readdir(root)).filter(x=>/^\d{3}_.*\.sql$/.test(x)).sort()){
   await db.query(await readFile(new URL(name,root),'utf8'));
  }
  await db.query('COMMIT');
 }finally{db.release();}
 const count=async(sql,params=[])=>Number((await pool.query(sql,params)).rows[0].n);
 const row=async(sql,params=[])=> (await pool.query(sql,params)).rows[0];
 async function fixture(){
  const suffix=randomBytes(6).toString('hex'),old=randomUUID(),target=randomUUID(),other=randomUUID();
  const o={removeUser:'old_'+suffix,adminUser:'new_'+suffix,familyDays:7,apply:false};
  for(const [id,username] of [[old,o.removeUser],[target,o.adminUser],[other,'other_'+suffix]]){
   await pool.query("INSERT INTO accounts(id,username,password_hash,email,email_verified_at) VALUES($1,$2,'fixture_password_hash',$3,now())",[id,username,username+'@example.invalid']);
   await pool.query("INSERT INTO sessions(id,account_id,device_name,access_hash,refresh_hash,access_expires_at,refresh_expires_at) VALUES($1,$2,'fixture',$3,$4,now()+interval '15 minutes',now()+interval '1 day')",[randomUUID(),id,randomBytes(32).toString('hex'),randomBytes(32).toString('hex')]);
  }
  await pool.query("UPDATE accounts SET role='superadmin' WHERE id=$1",[old]);
  return {old,target,other,o};
 }
 async function checkedApply(f,d=deps){
  const check=await maintain(pool,f.o,d);
  return maintain(pool,{...f.o,apply:true,expected:check.identity},d);
 }
 try{
  await t.test('Check does not delete accounts, revoke sessions or grant privileges',async()=>{
   const f=await fixture();
   const before=await row('SELECT role,password_hash,mfa_secret FROM accounts WHERE id=$1',[f.target]);
   const report=await maintain(pool,f.o,deps);
   assert.equal(report.status,'ready');
   assert.equal(await count('SELECT count(*) AS n FROM accounts WHERE id=$1',[f.old]),1);
   assert.equal(await count('SELECT count(*) AS n FROM sessions WHERE account_id=$1',[f.target]),1);
   assert.deepEqual(await row('SELECT role,password_hash,mfa_secret FROM accounts WHERE id=$1',[f.target]),before);
   assert.equal(await count('SELECT count(*) AS n FROM vpn_subscriptions WHERE account_id=$1',[f.target]),0);
  });
  await t.test('Delete owned and received devices, revoke peers, preserve unrelated users',async()=>{
   const f=await fixture(),server=randomUUID(),keys=[];
   await pool.query("INSERT INTO vpn_servers(id,name,country_code,city,protocol) VALUES($1,'Fixture','DE','Berlin','WireGuard')",[server]);
   await pool.query("INSERT INTO vpn_nodes(server_id,token_hash,interface_name,server_public_key,pool_prefix,capacity) VALUES($1,$2,'abyssfixture',$3,'10.99.0',20)",[server,randomBytes(32).toString('hex'),randomBytes(32).toString('base64')]);
   for(const [i,owner,recipient] of [[0,f.old,f.other],[1,f.other,f.old],[2,f.other,f.other]]){
    const device=randomUUID(),request=randomUUID(),key=randomBytes(32).toString('base64');keys.push(request);
    await pool.query("INSERT INTO vpn_access_devices(id,account_id,recipient_account_id,token_hash,name) VALUES($1,$2,$3,$4,'Fixture')",[device,owner,recipient,randomBytes(32).toString('hex')]);
    await pool.query("INSERT INTO vpn_enrollment_requests(id,account_id,server_id,public_key,device_name,access_device_id) VALUES($1,$2,$3,$4,'Fixture',$5)",[request,owner,server,key,device]);
    await pool.query("INSERT INTO vpn_managed_peers(id,request_id,server_id,public_key,slot,confirmed_state,confirmed_at) VALUES($1,$1,$2,$3,$4,'present',now())",[request,server,key,i+2]);
   }
   await pool.query("INSERT INTO vpn_orders(id,account_id,plan_code,days,amount_minor,currency,expires_at) VALUES($1,$2,'family',7,18000,'RUB',now()+interval '1 hour')",[randomUUID(),f.old]);
   await pool.query("INSERT INTO admin_audit(actor_id,target_id,action,reason,details) VALUES($1,$2,'block','Synthetic fixture','{}')",[f.old,f.other]);
   await pool.query("INSERT INTO vpn_subscriptions(account_id,plan_code,expires_at,granted_by) VALUES($1,'standard',now()+interval '2 days',$2)",[f.other,f.old]);
   const result=await checkedApply(f);
   assert.equal(result.status,'installed');
   assert.equal(result.revokedPeers,2);
   assert.equal(await count('SELECT count(*) AS n FROM accounts WHERE id=$1',[f.old]),0);
   assert.equal(await count('SELECT count(*) AS n FROM vpn_orders WHERE account_id=$1',[f.old]),0);
   assert.equal(await count('SELECT count(*) AS n FROM admin_audit WHERE actor_id=$1 OR target_id=$1',[f.old]),0);
   assert.equal(await count('SELECT count(*) AS n FROM vpn_access_devices WHERE account_id=$1 OR recipient_account_id=$1',[f.old]),0);
   assert.equal(await count('SELECT count(*) AS n FROM vpn_managed_peers WHERE id=ANY($1::uuid[]) AND revoked AND request_id IS NULL',[keys.slice(0,2)]),2);
   assert.equal((await row('SELECT revoked FROM vpn_managed_peers WHERE id=$1',[keys[2]])).revoked,false);
   assert.equal((await row('SELECT granted_by FROM vpn_subscriptions WHERE account_id=$1',[f.other])).granted_by,null);
   assert.equal(await count('SELECT count(*) AS n FROM sessions WHERE account_id=$1',[f.other]),1);
   assert.equal((await row('SELECT role FROM accounts WHERE id=$1',[f.target])).role,'superadmin');
   const term=await row("SELECT extract(epoch FROM(expires_at-now()))::int AS seconds,lifetime FROM vpn_subscriptions WHERE account_id=$1",[f.target]);
   assert.ok(term.seconds<=604800&&term.seconds>604780);
   assert.equal(term.lifetime,false);
  });
  await t.test('A repeat cannot extend the term or delete a newly registered namesake',async()=>{
   const f=await fixture();await checkedApply(f);
   const before=await row('SELECT expires_at FROM vpn_subscriptions WHERE account_id=$1',[f.target]);
   const result=await maintain(pool,{...f.o,apply:false},deps);
   assert.equal(result.status,'already_applied');
   assert.deepEqual(await row('SELECT expires_at FROM vpn_subscriptions WHERE account_id=$1',[f.target]),before);
   await pool.query("INSERT INTO accounts(id,username,password_hash) VALUES($1,$2,'different_fixture')",[randomUUID(),f.o.removeUser]);
   await assert.rejects(maintain(pool,f.o,deps),/completed_operation_state_changed/);
  });
  await t.test('Any failure rolls back deletion, role, sessions and grant',async()=>{
   const f=await fixture();
   const checked=await maintain(pool,f.o,deps);
   await assert.rejects(maintain(pool,{...f.o,apply:true,expected:checked.identity},{...deps,applySubscription:async()=>{throw Error('fixture_failure');}}),/fixture_failure/);
   assert.equal(await count('SELECT count(*) AS n FROM accounts WHERE id=$1',[f.old]),1);
   assert.equal((await row('SELECT role FROM accounts WHERE id=$1',[f.target])).role,'user');
   assert.equal(await count('SELECT count(*) AS n FROM sessions WHERE account_id=$1',[f.target]),1);
   assert.equal(await count('SELECT count(*) AS n FROM vpn_subscriptions WHERE account_id=$1',[f.target]),0);
  });
  await t.test('Preserve the target password, email, MFA and recovery credentials',async()=>{
   const f=await fixture();
   await pool.query("UPDATE accounts SET mfa_secret='fixture_encrypted_mfa',mfa_last_step=123,mfa_failures=1 WHERE id=$1",[f.target]);
   const before=await row('SELECT password_hash,email,email_verified_at,mfa_secret,mfa_last_step,mfa_failures FROM accounts WHERE id=$1',[f.target]);
   await checkedApply(f);
   assert.deepEqual(await row('SELECT password_hash,email,email_verified_at,mfa_secret,mfa_last_step,mfa_failures FROM accounts WHERE id=$1',[f.target]),before);
   assert.equal(await count('SELECT count(*) AS n FROM sessions WHERE account_id=$1',[f.target]),0);
  });
  await t.test('No implicit weakening of admin MFA policy',async()=>{
   const f=await fixture();
   await assert.rejects(maintain(pool,f.o,{...deps,passwordOnly:false}),/current_policy_requires_admin_mfa/);
   assert.equal(await count('SELECT count(*) AS n FROM accounts WHERE id=$1',[f.old]),1);
  });
  await t.test('Existing active subscriptions, disabled targets and changed identities are protected',async()=>{
   const f=await fixture(),check=await maintain(pool,f.o,deps);
   await assert.rejects(maintain(pool,{...f.o,apply:true,expected:{...check.identity,removeId:randomUUID()}},deps),/account_identity_changed/);
   await pool.query("INSERT INTO vpn_subscriptions(account_id,plan_code,expires_at) VALUES($1,'standard',now()+interval '30 days')",[f.target]);
   await assert.rejects(maintain(pool,f.o,deps),/existing_active_subscription_preserved/);
   await pool.query('DELETE FROM vpn_subscriptions WHERE account_id=$1',[f.target]);
   await pool.query('UPDATE accounts SET disabled=true WHERE id=$1',[f.target]);
   await assert.rejects(maintain(pool,f.o,deps),/active_verified_admin_account_required/);
   assert.equal(await count('SELECT count(*) AS n FROM accounts WHERE id=$1',[f.old]),1);
  });
  await t.test('Active operator jobs are not deleted while a worker is running',async()=>{
   const f=await fixture();
   await pool.query("INSERT INTO server_backup_jobs(id,actor_id,session_id,reason,status) VALUES($1,$2,$3,'Fixture operation','running')",[randomUUID(),f.old,randomUUID()]);
   await assert.rejects(maintain(pool,f.o,deps),/removed_account_has_active_operation/);
   assert.equal(await count('SELECT count(*) AS n FROM accounts WHERE id=$1',[f.old]),1);
  });
 }finally{await pool.end();}
});
