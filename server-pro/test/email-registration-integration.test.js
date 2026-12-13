import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes,createHmac } from 'node:crypto';
import { createPool } from '../src/db.js';
import { makeApp } from '../src/app.js';
import { hashToken } from '../src/security.js';

// Run only with a dedicated, migrated disposable PostgreSQL database.
test('email confirmation, resend, SMTP rollback, lockout and existing session contract', {skip:!process.env.DATABASE_URL}, async()=>{
 const pool=createPool(),secret=randomBytes(32),sent=[],names=[],emails=[];
 let fail=false;
 const app=await makeApp(pool,{emailRegistration:true,registrationMailer:{secret,async sendCode(to,code){if(fail)throw new Error('test SMTP error');sent.push({to,code});}}});
 const suffix=randomBytes(5).toString('hex'),password='Abc12345';
 const ip='127.0.0.1';
 const post=(path,payload,remoteAddress=ip)=>app.inject({method:'POST',url:'/v1/auth/'+path,payload,remoteAddress});
 const newIdentity=n=>{const username='testemail'+n+suffix,email=username+'@example.com';names.push(username);emails.push(email);return {username,email,password};};
 const start=async info=>{const r=await post('register',info);assert.equal(r.statusCode,202,r.body);return r.json().verificationId;};
 try{
  const a=newIdentity(1),id=await start(a),old=sent.at(-1).code;
  assert.equal((await pool.query('SELECT id FROM accounts WHERE username=$1',[a.username])).rowCount,0);
  assert.equal((await post('resend-email',{verificationId:id})).statusCode,429);
  await pool.query("UPDATE email_registration_pending SET sent_at=clock_timestamp()-interval '61 seconds' WHERE id_hash=$1",[hashToken(id)]);
  fail=true;assert.equal((await post('resend-email',{verificationId:id})).statusCode,503);fail=false;
  // Failed SMTP transaction does not replace the old code.
  const pending=await pool.query('SELECT code_hash FROM email_registration_pending WHERE id_hash=$1',[hashToken(id)]);
  assert.equal(pending.rows[0].code_hash,createHmac('sha256',secret).update('registration:'+id+':'+old).digest('hex'));
  const resend=await post('resend-email',{verificationId:id});assert.equal(resend.statusCode,202,resend.body);
  assert.notEqual(sent.at(-1).code,old);
  assert.equal((await post('verify-email',{verificationId:id,code:old})).statusCode,400);
  const verified=await post('verify-email',{verificationId:id,code:sent.at(-1).code});assert.equal(verified.statusCode,200,verified.body);
  const body=verified.json();assert.equal(body.account.email,a.email);assert.equal(body.account.emailVerified,true);assert.ok(body.accessToken);assert.ok(body.refreshToken);assert.equal(body.expiresIn,900);
  const me=await app.inject({method:'GET',url:'/v1/me',headers:{authorization:'Bearer '+body.accessToken}});assert.equal(me.statusCode,200);
  assert.equal((await post('verify-email',{verificationId:id,code:sent.at(-1).code})).statusCode,410);
  assert.equal((await post('login',{identifier:a.email,password})).statusCode,200);
  const b=newIdentity(2),id2=await start(b),wrong=sent.at(-1).code==='000000'?'000001':'000000';
  for(let i=0;i<5;i++)assert.equal((await post('verify-email',{verificationId:id2,code:wrong})).statusCode,i===4?410:400);
  assert.equal((await post('verify-email',{verificationId:id2,code:sent.at(-1).code})).statusCode,410);
  const c=newIdentity(3),id3=await start(c);
  await pool.query("UPDATE email_registration_pending SET expires_at=clock_timestamp()-interval '1 second' WHERE id_hash=$1",[hashToken(id3)]);
  assert.equal((await post('verify-email',{verificationId:id3,code:sent.at(-1).code},'127.0.0.2')).statusCode,410);
  assert.equal((await post('cancel-registration',{verificationId:id3})).statusCode,204);
  assert.equal((await pool.query('SELECT id_hash FROM email_registration_pending WHERE id_hash=$1',[hashToken(id3)])).rowCount,0);
 }finally{
  await app.close();
  await pool.query('DELETE FROM email_registration_pending WHERE username=ANY($1::text[])',[names]);
  await pool.query('DELETE FROM accounts WHERE username=ANY($1::text[])',[names]);
  const keys=['ip:'+ip,...emails.map(e=>'email:'+e)].map(v=>createHmac('sha256',secret).update('limit:'+v).digest('hex'));
  await pool.query('DELETE FROM email_registration_limits WHERE identity_hash=ANY($1::text[])',[keys]);
  await pool.end();
 }
});
