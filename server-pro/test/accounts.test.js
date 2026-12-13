import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { createPool } from '../src/db.js';
import { makeApp } from '../src/app.js';

test('registration, authentication, token rotation, session isolation and logout', { skip: !process.env.DATABASE_URL }, async () => {
  const pool = createPool();
  const app = await makeApp(pool);
  const names = [1,2].map(n => 'test_'+n+'_'+randomBytes(6).toString('hex'));
  const password = 'unique testing passphrase';
  const register = username => app.inject({method:'POST',url:'/v1/auth/register',payload:{username,password,deviceName:'test'}});
  const auth = accessToken => ({authorization:'Bearer '+accessToken});
  try {
    const registration = await register(names[0]);
    assert.equal(registration.statusCode,201);
    const a = registration.json();
    assert.equal(a.account.role,'user');
    assert.equal((await register(names[0])).statusCode,409);
    const b = (await register(names[1])).json();
    assert.equal((await app.inject({method:'GET',url:'/v1/me',headers:auth(a.accessToken)})).statusCode,200);
    assert.equal((await app.inject({method:'POST',url:'/v1/auth/login',payload:{username:names[0],password:'incorrect long password'}})).statusCode,401);
    const login = await app.inject({method:'POST',url:'/v1/auth/login',payload:{username:names[0],password}});
    assert.equal(login.statusCode,200);
    const refresh = () => app.inject({method:'POST',url:'/v1/auth/refresh',payload:{refreshToken:a.refreshToken}});
    const rotated = await Promise.all([refresh(),refresh()]);
    assert.deepEqual(rotated.map(x=>x.statusCode).sort(),[200,401]);
    const next = rotated.find(x=>x.statusCode===200).json();
    assert.equal((await app.inject({method:'GET',url:'/v1/me',headers:auth(a.accessToken)})).statusCode,401);
    assert.equal((await app.inject({method:'DELETE',url:'/v1/sessions/'+b.sessionId,headers:auth(next.accessToken)})).statusCode,204);
    assert.equal((await app.inject({method:'GET',url:'/v1/me',headers:auth(b.accessToken)})).statusCode,200);
    assert.equal((await app.inject({method:'GET',url:'/v1/sessions',headers:auth(next.accessToken)})).json().sessions.length,2);
    assert.equal((await app.inject({method:'POST',url:'/v1/auth/logout',headers:auth(next.accessToken)})).statusCode,204);
    assert.equal((await app.inject({method:'GET',url:'/v1/me',headers:auth(next.accessToken)})).statusCode,401);
    const db = await pool.query('SELECT password_hash FROM accounts WHERE username=$1',[names[0]]);
    assert.match(db.rows[0].password_hash,/^\$argon2id\$/);
  } finally {
    await app.close();
    await pool.query('DELETE FROM accounts WHERE username=ANY($1::text[])',[names]);
    await pool.end();
  }
});
