import {test} from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';
import {createPool} from '../src/db.js';
import {makeApp} from '../src/app.js';
import {hotp} from '../src/totp.js';
function decode(s){let v=0,bits=0,out=[];for(const c of s){v=(v<<5)|'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(c);bits+=5;if(bits>=8){bits-=8;out.push((v>>>bits)&255);}}return Buffer.from(out);}
test('MFA enrollment, replay rejection, sensitive action and recovery',{skip:!process.env.DATABASE_URL||!process.env.MFA_ENCRYPTION_KEY},async()=>{
 const pool=createPool(),app=await makeApp(pool);
 const username='mfa_'+randomBytes(8).toString('hex'),password='original test password';
 const post=(url,payload,token)=>app.inject({method:'POST',url,payload,headers:token?{authorization:'Bearer '+token}:{}});
 try{
  const reg=await post('/v1/auth/register',{username,password});assert.equal(reg.statusCode,201);
  const a=reg.json();
  const setup=await post('/v1/security/mfa/setup',{currentPassword:password},a.accessToken);assert.equal(setup.statusCode,200);
  const secret=decode(setup.json().secret),step=Math.floor(Date.now()/30000);
  const confirmation=await post('/v1/security/mfa/confirm',{otp:hotp(secret,step)},a.accessToken);assert.equal(confirmation.statusCode,200);
  const codes=confirmation.json().codes;assert.equal(codes.length,8);
  assert.equal((await post('/v1/auth/login',{username,password})).json().error,'otp_required');
  assert.equal((await post('/v1/auth/login',{username,password,otp:hotp(secret,step)})).json().error,'invalid_otp');
  assert.equal((await post('/v1/security/recovery',{currentPassword:password},a.accessToken)).json().error,'otp_required');
  const login=await post('/v1/auth/login',{username,password,otp:hotp(secret,step+1)});assert.equal(login.statusCode,200);
  assert.equal(login.json().account.mfaEnabled,true);
  assert.equal((await post('/v1/auth/recover',{username,code:codes[0],newPassword:'recovered test password'})).statusCode,204);
  const recovered=await post('/v1/auth/login',{username,password:'recovered test password'});assert.equal(recovered.statusCode,200);assert.equal(recovered.json().account.mfaEnabled,false);
 }finally{await app.close();await pool.query('DELETE FROM accounts WHERE username=$1',[username]);await pool.end();}
});
