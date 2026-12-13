import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes,createHash } from 'node:crypto';
import { createPool } from '../src/db.js';
import { makeApp } from '../src/app.js';

test('recovery codes, security history, password recovery and account removal', {skip:!process.env.DATABASE_URL}, async()=>{
  const pool=createPool(), app=await makeApp(pool);
  const username='sec_'+randomBytes(8).toString('hex');
  const password='original test password', next='recovered test password';
  const post=(url,payload,token)=>app.inject({method:'POST',url,payload,headers:token?{authorization:'Bearer '+token}:{}});
  const get=(url,token)=>app.inject({method:'GET',url,headers:{authorization:'Bearer '+token}});
  try {
    const reg=await post('/v1/auth/register',{username,password}); assert.equal(reg.statusCode,201);
    const a=reg.json();
    assert.equal((await post('/v1/security/recovery',{currentPassword:'invalid test password'},a.accessToken)).statusCode,403);
    const generated=await post('/v1/security/recovery',{currentPassword:password},a.accessToken);
    assert.equal(generated.statusCode,200);
    const codes=generated.json().codes;
    assert.equal(codes.length,8); assert.equal(new Set(codes).size,8);
    assert.ok(codes.every(code=>/^[0-9a-f]{32}$/.test(code)));
    const hashes=(await pool.query('SELECT code_hash FROM recovery_codes WHERE account_id=$1',[a.account.id])).rows.map(r=>r.code_hash);
    assert.ok(codes.every(code=>hashes.includes(createHash('sha256').update(code).digest('hex'))));
    assert.equal((await get('/v1/security/recovery',a.accessToken)).json().count,8);
    const attempt=()=>post('/v1/auth/recover',{username,code:codes[0],newPassword:next});
    const results=await Promise.all([attempt(),attempt()]);
    assert.deepEqual(results.map(x=>x.statusCode).sort(),[204,401]);
    assert.equal((await get('/v1/me',a.accessToken)).statusCode,401);
    assert.equal((await post('/v1/auth/refresh',{refreshToken:a.refreshToken})).statusCode,401);
    assert.equal((await post('/v1/auth/recover',{username,code:codes[1],newPassword:password})).statusCode,401);
    const login=await post('/v1/auth/login',{username,password:next}); assert.equal(login.statusCode,200);
    const b=login.json();
    assert.equal((await get('/v1/security/recovery',b.accessToken)).json().count,0);
    const history=(await get('/v1/security/history',b.accessToken)).json().events;
    assert.ok(history.some(e=>e.type==='recovery'));
    assert.equal((await post('/v1/account/delete',{currentPassword:next,confirmation:'DELETE'},b.accessToken)).statusCode,204);
    assert.equal((await get('/v1/me',b.accessToken)).statusCode,401);
    assert.equal((await pool.query('SELECT id FROM accounts WHERE id=$1',[a.account.id])).rowCount,0);
    assert.equal((await pool.query('SELECT id FROM account_events WHERE account_id=$1',[a.account.id])).rowCount,0);
  } finally {await app.close();await pool.query('DELETE FROM accounts WHERE username=$1',[username]);await pool.end();}
});
