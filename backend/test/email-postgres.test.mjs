import test from 'node:test';
import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {readFile} from 'node:fs/promises';
import {createServer} from 'node:http';
import {PostgresStore} from '../src/store.mjs';
import {createApp} from '../src/app.mjs';
import {digest} from '../src/security.mjs';

test('PostgreSQL: код, транзакция аккаунта и сессии, гонки, отмена и истечение',
 {skip:!process.env.TEST_DATABASE_URL},async t=>{
  const {default:pg}=await import('pg');
  const schema='abysscore_email_'+randomUUID().replaceAll('-','');
  const bootstrap=new pg.Pool({connectionString:process.env.TEST_DATABASE_URL});
  await bootstrap.query('CREATE SCHEMA '+schema);
  const pool=new pg.Pool({connectionString:process.env.TEST_DATABASE_URL,options:'-c search_path='+schema+',public',max:8});
  t.after(async()=>{await pool.end();await bootstrap.query('DROP SCHEMA '+schema+' CASCADE');await bootstrap.end();});
  for(const name of ['001_auth.sql','002_subscriptions.sql','003_email_verification.sql'])
    await pool.query((await readFile(new URL('../migrations/'+name,import.meta.url),'utf8')).replace('TO abysscore;','TO '+schema+';'));
  const letters=[],store=new PostgresStore(pool);
  const server=createServer(await createApp(store,{codeSecret:'ci-only-secret'.repeat(4),mailer:{async sendCode(to,code){letters.push({to,code});}}}));
  await new Promise(r=>server.listen(0,'127.0.0.1',r));t.after(()=>new Promise(r=>server.close(r)));
  const base='http://127.0.0.1:'+server.address().port;
  const req=async(path,body,token)=>{
    const r=await fetch(base+path,{method:body===undefined?'GET':'POST',headers:{'Content-Type':'application/json',...(token?{Authorization:'Bearer '+token}:{})},...(body===undefined?{}:{body:JSON.stringify(body)})});
    return {status:r.status,body:r.status===204?null:await r.json()};
  };
  const input={email:'first@example.com',username:'FirstUser',password:'ci-test-password-only'};
  t.beforeEach(()=>pool.query('TRUNCATE auth_limits'));
  async function begin(extra={}){
    const r=await req('/v1/auth/register',{...input,...extra});assert.equal(r.status,202,JSON.stringify(r.body));
    return {verificationId:r.body.verificationId,code:letters.at(-1).code};
  }
  await t.test('до кода нет аккаунта; две параллельные проверки выдают ровно одну сессию',async()=>{
    const p=await begin();
    const row=(await pool.query('SELECT * FROM pending_registrations')).rows[0];
    assert.notEqual(row.code_hash,p.code);assert.notEqual(row.id_hash,p.verificationId);
    assert.equal((await pool.query('SELECT count(*) FROM users')).rows[0].count,'0');
    const replies=await Promise.all([req('/v1/auth/verify-email',p),req('/v1/auth/verify-email',p)]);
    assert.deepEqual(replies.map(r=>r.status).sort(),[200,410]);
    const good=replies.find(r=>r.status===200);assert.equal((await req('/v1/me',undefined,good.body.token)).status,200);
    assert.equal((await pool.query('SELECT count(*) FROM sessions')).rows[0].count,'1');
    assert.ok((await pool.query('SELECT email_verified_at FROM users')).rows[0].email_verified_at);
  });
  await t.test('конкурирующие регистрации одного email не перезаписывают пароль или аккаунт',async()=>{
    const a=await begin({email:'raced@example.com',username:'RacedOne'});
    const b=await begin({email:'raced@example.com',username:'RacedTwo',password:'other-ci-password'});
    const replies=await Promise.all([req('/v1/auth/verify-email',a),req('/v1/auth/verify-email',b)]);
    assert.deepEqual(replies.map(r=>r.status).sort(),[200,409]);
    assert.equal((await pool.query("SELECT count(*) FROM users WHERE email='raced@example.com'")).rows[0].count,'1');
  });
  await t.test('истечение ровно на границе и отмена запрещают подтверждение',async()=>{
    for(const cancel of [true,false]){
      const p=await begin({email:'cancel'+cancel+'@example.com',username:'Cancel'+cancel});
      if(cancel)assert.equal((await req('/v1/auth/cancel-registration',{verificationId:p.verificationId})).status,204);
      else await pool.query("UPDATE pending_registrations SET expires_at=clock_timestamp() WHERE id_hash=$1",[digest(p.verificationId)]);
      assert.equal((await req('/v1/auth/verify-email',p)).status,410);
    }
  });
  await t.test('ожидание блокировки не продлевает срок кода',async()=>{
    const p=await begin({email:'waiting@example.com',username:'WaitingUser'});
    const lock=await pool.connect();
    try {
      await lock.query('BEGIN');
      await lock.query("UPDATE pending_registrations SET expires_at=clock_timestamp()+interval '100 milliseconds' WHERE id_hash=$1",[digest(p.verificationId)]);
      const checking=req('/v1/auth/verify-email',p);
      await new Promise(r=>setTimeout(r,250));
      await lock.query('COMMIT');
      assert.equal((await checking).status,410);
    } finally {await lock.query('ROLLBACK');lock.release();}
  });
  await t.test('пять ошибок при гонке расходуют общий лимит, правильный код затем запрещён',async()=>{
    const p=await begin({email:'lock@example.com',username:'LockedUser'});
    const code=p.code==='000000'?'999999':'000000';
    const replies=await Promise.all(Array.from({length:5},()=>req('/v1/auth/verify-email',{...p,code})));
    assert.equal(replies.filter(r=>r.status===400).length,4);assert.equal(replies.filter(r=>r.status===410).length,1);
    assert.equal((await req('/v1/auth/verify-email',p)).status,410);
  });
  await t.test('повторная отправка: только один параллельный запрос меняет код',async()=>{
    const p=await begin({email:'resend@example.com',username:'ResendUser'});
    const body={verificationId:p.verificationId};
    assert.equal((await req('/v1/auth/resend-email',body)).status,429);
    await pool.query("UPDATE pending_registrations SET expires_at=clock_timestamp()+interval '13 minutes',attempts=2 WHERE id_hash=$1",[digest(p.verificationId)]);
    const before=letters.length;
    const replies=await Promise.all([req('/v1/auth/resend-email',body),req('/v1/auth/resend-email',body)]);
    assert.equal(replies.filter(r=>r.status===202).length,1);
    assert.equal(letters.length,before+1);
    const fresh=letters.at(-1).code;assert.notEqual(fresh,p.code);
    const row=(await pool.query('SELECT attempts FROM pending_registrations WHERE id_hash=$1',[digest(p.verificationId)])).rows[0];
    assert.equal(row.attempts,2);
    assert.equal((await req('/v1/auth/verify-email',p)).status,400);
    assert.equal((await req('/v1/auth/verify-email',{...body,code:fresh})).status,200);
  });
  await t.test('старый неподтверждённый аккаунт подтверждается только с прежним паролем',async()=>{
    const old=(await pool.query("SELECT * FROM users WHERE email='first@example.com'")).rows[0];
    await pool.query('UPDATE users SET email_verified_at=NULL WHERE id=$1',[old.id]);
    assert.equal((await req('/v1/auth/login',{identifier:input.username,password:input.password})).status,403);
    assert.equal((await req('/v1/auth/register',{...input,password:'wrong-ci-password'})).status,409);
    const p=await begin();const r=await req('/v1/auth/verify-email',p);
    assert.equal(r.status,200);assert.equal(r.body.user.id,old.id);
  });
});
