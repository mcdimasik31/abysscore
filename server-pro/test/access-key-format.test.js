import {test} from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';
import {createPool} from '../src/db.js';
import {makeApp} from '../src/app.js';
import {newAccessKey,parseAccessKey,rotateAccessKey} from '../src/access-key.js';
import {newToken,hashToken} from '../src/security.js';

test('new keys are 24 uppercase ASCII alphanumerics; parsing is strict and hash is domain-separated',()=>{
 const keys=new Set(Array.from({length:1000},()=>newAccessKey()));
 assert.equal(keys.size,1000);
 for(const key of keys){
  assert.match(key,/^[A-Z0-9]{24}$/);
  assert.deepEqual(parseAccessKey(key),{version:2,hash:hashToken('access:v2:'+key)});
 }
 const legacy=newToken();
 assert.deepEqual(parseAccessKey('AC-'+legacy),{version:1,hash:hashToken(legacy)});
 for(const invalid of [null,123,'a'.repeat(24),'A'.repeat(23),'A'.repeat(25),'A'.repeat(24)+'\n','А'.repeat(24),'A'.repeat(23)+'-',' AC-'+legacy])
  assert.equal(parseAccessKey(invalid),null);
});

test('database rotation retries a real unique collision and does not rotate to the same secret',{skip:!process.env.DATABASE_URL},async()=>{
 const pool=createPool(),db=await pool.connect();
 const names=['key_a_'+randomBytes(6).toString('hex'),'key_b_'+randomBytes(6).toString('hex')];
 try{
  await db.query('BEGIN');
  const {rows:[a,b]}=await db.query("INSERT INTO accounts(id,username,password_hash) VALUES(gen_random_uuid(),$1,'fixture'),(gen_random_uuid(),$2,'fixture') RETURNING id",names);
  const existing=newAccessKey(),prior=newAccessKey(),next=newAccessKey();
  assert.equal(await rotateAccessKey(db,a.id,()=>existing),existing);
  assert.equal(await rotateAccessKey(db,b.id,()=>prior),prior);
  const attempts=[existing,prior,next];
  assert.equal(await rotateAccessKey(db,b.id,()=>attempts.shift()),next);
  assert.equal((await db.query('SELECT key_hash FROM vpn_access_keys WHERE account_id=$1',[a.id])).rows[0].key_hash,parseAccessKey(existing).hash);
  assert.equal((await db.query('SELECT key_hash FROM vpn_access_keys WHERE account_id=$1',[b.id])).rows[0].key_hash,parseAccessKey(next).hash);
  assert.equal(await rotateAccessKey(db,b.id,()=>existing),null);
  assert.equal((await db.query('SELECT key_hash FROM vpn_access_keys WHERE account_id=$1',[b.id])).rows[0].key_hash,parseAccessKey(next).hash);
 }finally{await db.query('ROLLBACK');db.release();await pool.end();}
});

test('legacy activation survives migration, rotation preserves device tokens, new key is owner-only',{skip:!process.env.DATABASE_URL},async()=>{
 const pool=createPool(),app=await makeApp(pool);
 const names=['key_owner_'+randomBytes(6).toString('hex'),'key_other_'+randomBytes(6).toString('hex')];
 const password='unique key format fixture password';
 let seq=0;
 const req=(method,url,payload,authorization)=>app.inject({method,url,...(payload?{payload}:{}),headers:authorization?{authorization}:{},remoteAddress:'192.0.2.'+(++seq)});
 try{
  const owner=(await req('POST','/v1/auth/register',{username:names[0],password})).json();
  const other=(await req('POST','/v1/auth/register',{username:names[1],password})).json();
  const auth='Bearer '+owner.accessToken,otherAuth='Bearer '+other.accessToken,id=owner.account.id;
  await pool.query("INSERT INTO vpn_subscriptions(account_id,plan_code,expires_at) VALUES($1,'standard',now()+interval '30 days')",[id]);
  const legacy=newToken(),oldDevice=newToken();
  await pool.query('INSERT INTO vpn_access_keys(account_id,key_hash,key_version) VALUES($1,$2,1)',[id,hashToken(legacy)]);
  const activate=(key,deviceToken,authorization)=>req('POST','/v1/access/activate',{accessKey:key,deviceToken,name:'fixture'},authorization);
  const before=await req('GET','/v1/access',null,auth);
  assert.equal(before.json().keyVersion,1);
  assert.equal((await activate('AC-'+legacy,oldDevice)).statusCode,201);
  const issued=await req('POST','/v1/access/key',{currentPassword:password},auth);
  assert.equal(issued.statusCode,200);assert.equal(issued.headers['cache-control'],'no-store');
  const {accessKey,keyVersion}=issued.json();assert.equal(keyVersion,2);assert.match(accessKey,/^[A-Z0-9]{24}$/);
  assert.deepEqual((await pool.query('SELECT key_hash,key_version FROM vpn_access_keys WHERE account_id=$1',[id])).rows[0],{key_hash:parseAccessKey(accessKey).hash,key_version:2});
  const read=await req('GET','/v1/access',null,auth);assert.equal(read.json().keyVersion,2);
  assert.ok(!read.body.includes(accessKey)&&!read.body.includes(parseAccessKey(accessKey).hash));
  assert.equal((await activate('AC-'+legacy,newToken())).statusCode,401);
  assert.equal((await req('GET','/v1/access/device',null,'Device '+oldDevice)).statusCode,200);
  assert.equal((await activate(accessKey,newToken())).statusCode,401);
  assert.equal((await activate(accessKey,newToken(),otherAuth)).statusCode,401);
  assert.equal((await activate(accessKey,newToken(),auth)).statusCode,201);
  await pool.query("UPDATE vpn_subscriptions SET expires_at=now()-interval '1 second' WHERE account_id=$1",[id]);
  assert.equal((await activate(accessKey,newToken(),auth)).statusCode,401);
  assert.equal((await req('GET','/v1/access/device',null,'Device '+oldDevice)).statusCode,401);
 }finally{await app.close();try{await pool.query('DELETE FROM accounts WHERE username=ANY($1::text[])',[names]);}finally{await pool.end();}}
});
