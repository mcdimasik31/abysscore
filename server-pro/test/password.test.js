import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { createPool } from '../src/db.js';
import { makeApp } from '../src/app.js';

test('password change requires current password and revokes every session', { skip: !process.env.DATABASE_URL }, async () => {
  const pool = createPool();
  const app = await makeApp(pool);
  const username = 'pw_'+randomBytes(8).toString('hex');
  const oldPassword = 'old unique testing password';
  const newPassword = 'new unique testing password';
  const post = (url,payload,token) => app.inject({method:'POST',url,payload,headers:token ? {authorization:'Bearer '+token} : {}});
  const auth = accessToken => ({authorization:'Bearer '+accessToken});
  try {
    const registration = await post('/v1/auth/register',{username,password:oldPassword});
    assert.equal(registration.statusCode,201);
    const first = registration.json();
    const login = await post('/v1/auth/login',{username,password:oldPassword});
    assert.equal(login.statusCode,200);
    const second = login.json();
    assert.equal((await post('/v1/auth/password',{currentPassword:'wrong password 123',newPassword},first.accessToken)).statusCode,403);
    assert.equal((await post('/v1/auth/password',{currentPassword:oldPassword,newPassword:oldPassword},first.accessToken)).statusCode,400);
    assert.equal((await post('/v1/auth/password',{currentPassword:oldPassword,newPassword},first.accessToken)).statusCode,204);
    for(const s of [first,second]) {
      assert.equal((await app.inject({method:'GET',url:'/v1/me',headers:auth(s.accessToken)})).statusCode,401);
      assert.equal((await post('/v1/auth/refresh',{refreshToken:s.refreshToken})).statusCode,401);
    }
    assert.equal((await post('/v1/auth/login',{username,password:oldPassword})).statusCode,401);
    assert.equal((await post('/v1/auth/login',{username,password:newPassword})).statusCode,200);
  } finally {
    await app.close();
    await pool.query('DELETE FROM accounts WHERE username=$1',[username]);
    await pool.end();
  }
});
