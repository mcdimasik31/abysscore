import test from 'node:test';
import assert from 'node:assert/strict';
import nodemailer from 'nodemailer';
import {smtpOptions,verificationMessage,createMailer} from '../src/mailer.mjs';
test('SMTP требует TLS, проверяет сертификаты; письмо содержит только одноразовый код',async()=>{
  const env={SMTP_HOST:'smtp.example.com',SMTP_USER:'noreply',SMTP_PASSWORD:'test-only',SMTP_FROM:'noreply@example.com',EMAIL_CODE_SECRET:'test-only-secret'.repeat(4)};
  for(const port of ['465','587']) {
    const o=smtpOptions({...env,SMTP_PORT:port});
    assert.equal(o.secure,port==='465');assert.equal(o.requireTLS,true);assert.equal(o.tls.rejectUnauthorized,true);
    assert.equal(o.debug,false);assert.equal(o.logger,false);
  }
  assert.equal(createMailer({}),null);assert.throws(()=>smtpOptions({...env,SMTP_PORT:'25'}));
  const result=await nodemailer.createTransport({jsonTransport:true}).sendMail(verificationMessage(env.SMTP_FROM,'tester@example.com','012345'));
  const letter=JSON.parse(result.message);
  assert.match(letter.text,/012345/);assert.match(letter.text,/15/);
  assert.equal(letter.to[0].address,'tester@example.com');assert.ok(!letter.text.includes(env.SMTP_PASSWORD));
});
