import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { createApp } from '../src/app.mjs';

export class MemoryStore {
  users=[];sessions=new Map();limits=new Map();pending=new Map();
  async ping() {}
  async findUser(id){return this.users.find(u=>u.email.toLowerCase()===id||u.username.toLowerCase()===id);}
  async createSession(hash,id,expiry){this.sessions.set(hash,{id,expiry});}
  async userForSession(hash){const s=this.sessions.get(hash);return s&&s.expiry>new Date()?this.users.find(u=>u.id===s.id&&u.active&&u.email_verified_at):undefined;}
  async deleteSession(hash){this.sessions.delete(hash);}
  async consumeLimit(key,limit){const n=(this.limits.get(key)??0)+1;this.limits.set(key,n);return n<=limit;}
  async createPending(p){this.pending.set(p.idHash,{...p,attempts:0,expires_at:new Date(Date.now()+900000)});return {...this.pending.get(p.idHash),server_now:new Date()};}
  async pendingForResend(hash){
    const p=this.pending.get(hash);
    return p&&{email:p.email,code_hash:p.codeHash,expires_at:p.expires_at,attempts:p.attempts,
      valid:p.expires_at>Date.now(),ready:p.expires_at-Date.now()<=840000};
  }
  async rotatePendingCode(hash,oldHash,newHash){
    const p=this.pending.get(hash);
    if(!p||p.codeHash!==oldHash||p.attempts>=5||p.expires_at<=Date.now()||p.expires_at-Date.now()>840000)return;
    const now=new Date();p.codeHash=newHash;p.expires_at=new Date(+now+900000);
    return {expires_at:p.expires_at,server_now:now};
  }
  async restorePendingCode(hash,newHash,oldHash,oldExpiry){
    const p=this.pending.get(hash);
    if(p?.codeHash===newHash){p.codeHash=oldHash;p.expires_at=oldExpiry;}
  }
  async cancelPending(hash){this.pending.delete(hash);}
  async completePending(id,code,token,expiry){
    const p=this.pending.get(id);
    if(!p||p.expires_at<=new Date()||p.attempts>=5)return {state:'expired'};
    if(p.codeHash!==code)return {state:++p.attempts>=5?'locked':'invalid'};
    this.pending.delete(id);
    if(this.users.some(u=>u.email===p.email||u.username.toLowerCase()===p.username.toLowerCase()))return {state:'conflict'};
    const user={id:'test-user-id',email:p.email,username:p.username,password_hash:p.passwordHash,active:true,email_verified_at:new Date()};
    this.users.push(user);await this.createSession(token,user.id,expiry);return {state:'ok',user};
  }
}
test('Письмо, код, автоматический вход, отмена и ошибки через HTTP',async t=>{
  const store=new MemoryStore(),letters=[];
  const server=createServer(await createApp(store,{codeSecret:'test-only-secret-'.repeat(3),mailer:{async sendCode(to,code){letters.push({to,code});}}}));
  await new Promise(r=>server.listen(0,'127.0.0.1',r));t.after(()=>new Promise(r=>server.close(r)));
  const base='http://127.0.0.1:'+server.address().port;
  const req=(route,body,token)=>fetch(base+route,{method:body===undefined?'GET':'POST',headers:{'Content-Type':'application/json',...(token?{Authorization:'Bearer '+token}:{})},...(body===undefined?{}:{body:JSON.stringify(body)})});
  const input={email:'Tester@Example.com',username:'Tester123',password:'a long test-only password'};
  let challenge,token;
  t.beforeEach(()=>store.limits.clear());
  await t.test('валидация до отправки',async()=>{
    assert.equal((await req('/v1/auth/register',{...input,password:'1234567'})).status,400);
    assert.equal((await req('/v1/auth/register',{...input,email:'bad'})).status,400);assert.equal(letters.length,0);
  });
  await t.test('до кода нет ни пользователя, ни сессии, в БД только хеши',async()=>{
    const r=await req('/v1/auth/register',input);assert.equal(r.status,202);challenge=await r.json();
    assert.equal(r.headers.get('cache-control'),'no-store');assert.equal(challenge.token,undefined);
    assert.match(challenge.verificationId,/^[A-Za-z0-9_-]{43}$/);
    assert.equal(new Date(challenge.expiresAt)-new Date(challenge.serverNow),900000);
    assert.equal(store.users.length,0);assert.equal(store.sessions.size,0);
    const p=[...store.pending.values()][0];
    assert.match(p.passwordHash,/^scrypt\$131072\$/);assert.notEqual(p.codeHash,letters[0].code);
    assert.equal(store.pending.has(challenge.verificationId),false);assert.match(letters[0].code,/^[0-9]{6}$/);
    assert.equal((await req('/v1/auth/login',{identifier:input.username,password:input.password})).status,401);
  });
  await t.test('неверный и некорректный коды не авторизуют',async()=>{
    assert.equal((await req('/v1/auth/verify-email',{...challenge,code:'12345'})).status,400);
    const wrong=letters[0].code==='000000'?'999999':'000000';
    assert.equal((await req('/v1/auth/verify-email',{verificationId:challenge.verificationId,code:wrong})).status,400);
    assert.equal(store.sessions.size,0);
  });
  await t.test('подтверждение сразу выдаёт сессию; повтор запрещён',async()=>{
    const r=await req('/v1/auth/verify-email',{verificationId:challenge.verificationId,code:letters[0].code});
    assert.equal(r.status,200);const body=await r.json();token=body.token;
    assert.equal(body.user.username,input.username);assert.equal(body.user.email,'tester@example.com');
    assert.match(token,/^[A-Za-z0-9_-]{43}$/);assert.equal(store.sessions.has(token),false);
    assert.equal((await req('/v1/me',undefined,token)).status,200);
    assert.equal((await req('/v1/auth/verify-email',{verificationId:challenge.verificationId,code:letters[0].code})).status,410);
  });
  await t.test('существующий аккаунт не перезаписывается',async()=>{
    assert.equal((await req('/v1/auth/register',{...input,username:'tester123'})).status,409);
    assert.equal(letters.length,1);
  });
  await t.test('вход, выход, неверный пароль и неизвестный пользователь',async()=>{
    const r=await req('/v1/auth/login',{identifier:'TESTER@EXAMPLE.COM',password:input.password});
    assert.equal(r.status,200);const value=await r.json();
    assert.equal((await req('/v1/auth/logout',{},value.token)).status,204);
    assert.equal((await req('/v1/me',undefined,value.token)).status,401);
    const a=await req('/v1/auth/login',{identifier:input.username,password:'bad'});
    const b=await req('/v1/auth/login',{identifier:'absent',password:'bad'});
    assert.equal(a.status,401);assert.deepEqual(await a.json(),await b.json());
  });
  await t.test('отмена и истечение кода не создают аккаунт',async()=>{
    for(const cancel of [true,false]){
      const r=await req('/v1/auth/register',{...input,email:'cancel'+cancel+'@example.com',username:'Cancel'+cancel});
      const p=await r.json(),code=letters.at(-1).code;
      if(cancel)assert.equal((await req('/v1/auth/cancel-registration',{verificationId:p.verificationId})).status,204);
      else [...store.pending.values()].at(-1).expires_at=new Date(0);
      assert.equal((await req('/v1/auth/verify-email',{verificationId:p.verificationId,code})).status,410);
    }
    assert.equal(store.users.length,1);
  });
  await t.test('пять ошибок блокируют даже правильный код',async()=>{
    const p=await (await req('/v1/auth/register',{...input,email:'locked@example.com',username:'LockedUser'})).json();
    const code=letters.at(-1).code,wrong=code==='000000'?'999999':'000000';
    for(let i=0;i<5;i++)assert.equal((await req('/v1/auth/verify-email',{verificationId:p.verificationId,code:wrong})).status,i===4?410:400);
    assert.equal((await req('/v1/auth/verify-email',{verificationId:p.verificationId,code})).status,410);
  });
  await t.test('повторная отправка: пауза, новый код и прежний лимит попыток',async()=>{
    const r=await req('/v1/auth/register',{...input,email:'resend@example.com',username:'ResendUser'});
    assert.equal(r.status,202);const c=await r.json(),old=letters.at(-1).code;
    const body={verificationId:c.verificationId};
    assert.equal((await req('/v1/auth/resend-email',body)).status,429);
    const pending=[...store.pending.values()].at(-1);
    const wrong=old==='000000'?'999999':'000000';
    assert.equal((await req('/v1/auth/verify-email',{...body,code:wrong})).status,400);
    pending.expires_at=new Date(Date.now()+830000);
    const resent=await req('/v1/auth/resend-email',body);assert.equal(resent.status,202);
    const next=await resent.json(),fresh=letters.at(-1).code;
    assert.equal(next.verificationId,c.verificationId);assert.notEqual(fresh,old);
    assert.equal(new Date(next.expiresAt)-new Date(next.serverNow),900000);
    assert.equal(pending.attempts,1);
    assert.equal((await req('/v1/auth/verify-email',{...body,code:old})).status,400);
    assert.equal((await req('/v1/auth/verify-email',{...body,code:fresh})).status,200);
    assert.equal((await req('/v1/auth/resend-email',body)).status,410);
  });
  await t.test('письма и попытки ограничены',async()=>{
    let r;for(let i=0;i<4;i++)r=await req('/v1/auth/register',{...input,email:'rate@example.com',username:'RateTest'});
    assert.equal(r.status,429);
    assert.equal((await req('/v1/auth/register',{x:'x'.repeat(5000)})).status,413);
  });
});
test('SMTP не настроен или отказал: нет ложной успешной регистрации',async t=>{
  for(const mailer of [null,{async sendCode(){throw Error('delivery failed');}}]){
    const store=new MemoryStore(),server=createServer(await createApp(store,{mailer,codeSecret:'test-secret'.repeat(4)}));
    await new Promise(r=>server.listen(0,'127.0.0.1',r));
    const r=await fetch('http://127.0.0.1:'+server.address().port+'/v1/auth/register',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({email:'mail@example.com',username:'MailTest',password:'test-password-only'})});
    assert.equal(r.status,503);assert.equal(store.pending.size,0);assert.equal(store.users.length,0);
    await new Promise(r=>server.close(r));
  }
});
