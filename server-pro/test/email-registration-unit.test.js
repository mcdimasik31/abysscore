import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { normalizeEmail,validEmail,validCode,newCode,codeDigest,equalDigest,registrationEnabled,smtpSettings,verificationMessage,registerEmailRoutes } from '../src/email-registration.js';

test('email normalization, single-recipient validation and leading zero codes',()=>{
  assert.equal(normalizeEmail('  Example+tag@Example.COM  '),'example+tag@example.com');
  assert.equal(validEmail('example+tag@example.com'),true);
  for(const email of ['','a@b','a@b.com@','x@y.com\r\nBcc:a@b.com','x@y.com,a@b.com','a..b@c.com','x@-abc.com','x@abc..com','x@abc.com.','x@abc.c_m'])assert.equal(validEmail(email),false,email);
  assert.equal(validCode('000123'),true);
  for(const code of [123456,'12345','1234567','12a456'])assert.equal(validCode(code),false);
  for(let i=0;i<100;i++)assert.equal(validCode(newCode()),true);
});
test('code digest uses independent secret and binds the challenge ID',()=>{
  const secret=randomBytes(32),id=randomBytes(32).toString('base64url'),code='000123';
  const digest=codeDigest(secret,id,code);
  assert.match(digest,/^[0-9a-f]{64}$/);
  assert.equal(equalDigest(digest,codeDigest(secret,id,code)),true);
  assert.equal(equalDigest(digest,codeDigest(secret,id,'000124')),false);
  assert.equal(equalDigest(digest,codeDigest(secret,id+'x',code)),false);
  assert.equal(equalDigest(digest,codeDigest(randomBytes(32),id,code)),false);
  assert.equal(equalDigest(digest,'invalid'),false);
});
test('SMTP refuses incomplete/insecure settings and requires certificate verification',()=>{
  assert.equal(registrationEnabled({}),false);
  assert.equal(registrationEnabled({ABYSSCORE_EMAIL_REGISTRATION:'true'}),true);
  assert.throws(()=>registrationEnabled({ABYSSCORE_EMAIL_REGISTRATION:'yes'}));
  assert.equal(smtpSettings({}),null);
  const config={SMTP_HOST:'smtp.example.com',SMTP_PORT:'465',SMTP_USER:'mail',SMTP_PASSWORD:'example',SMTP_FROM:'mail@example.com',EMAIL_CODE_SECRET:'ab'.repeat(32)};
  const settings=smtpSettings(config);
  assert.equal(settings.transport.secure,true);
  assert.equal(settings.transport.requireTLS,true);
  assert.equal(settings.transport.tls.rejectUnauthorized,true);
  assert.equal(settings.transport.tls.minVersion,'TLSv1.2');
  assert.equal(settings.secret.length,32);
  assert.equal(smtpSettings({...config,SMTP_PORT:'587'}).transport.secure,false);
  assert.equal(smtpSettings({...config,SMTP_PORT:'25'}),null);
  assert.equal(smtpSettings({...config,EMAIL_CODE_SECRET:'short'}),null);
  assert.equal(smtpSettings({...config,SMTP_PASSWORD:''}),null);
  const msg=verificationMessage('mail@example.com','test@example.com','000123');
  assert.match(msg.text,/000123/);assert.match(msg.text,/15 минут/);
  assert.throws(()=>verificationMessage('mail@example.com','x@y.com,a@b.com','000123'));
});
test('enabled registration without SMTP fails closed before touching DB',async()=>{
  const routes=new Map(),app={post(path,options,handler){routes.set(path,handler);}};
  const pool={query(){throw new Error('must not query');}};
  registerEmailRoutes(app,pool,{mailer:null,normalizeUsername:x=>x,validUsername:()=>true,validPassword:()=>true,object:()=>({}),string:()=>({}),limited:()=>({})});
  const reply={status:200,code(status){this.status=status;return this;},send(body){return {status:this.status,body};}};
  const response=await routes.get('/v1/auth/register')({body:{username:'tester',password:'test password',email:'test@example.com'}},reply);
  assert.deepEqual(response,{status:503,body:{error:'email_unavailable'}});
  assert.deepEqual([...routes.keys()],['/v1/auth/register','/v1/auth/resend-email','/v1/auth/cancel-registration','/v1/auth/verify-email']);
});
