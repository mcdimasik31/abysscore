import {test} from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes,randomUUID} from 'node:crypto';
import {createPool} from '../src/db.js';
import {makeApp} from './fixtures/legacy-app.js';
test('enrollment retry preserves ID and does not reveal another account request',{skip:!process.env.DATABASE_URL},async()=>{
 const pool=createPool(),app=await makeApp(pool);
 const names=[1,2].map(n=>'retry_'+n+'_'+randomBytes(6).toString('hex')),id=randomUUID();
 const req=(method,url,payload,token)=>app.inject({method,url,...(payload?{payload}:{}),headers:token?{authorization:'Bearer '+token}:{}});
 try{
  await pool.query("INSERT INTO vpn_servers(id,name,country_code,city,protocol,enabled,accepting_requests) VALUES($1,'CI','DE','Test','WireGuard',true,true)",[id]);
  const password='unique test password';
  const accounts=[];
  for(const username of names){
   const response=await req('POST','/v1/auth/register',{username,password});assert.equal(response.statusCode,201);accounts.push(response.json());
  }
  const [a,b]=accounts;
  const payload={serverId:id,publicKey:randomBytes(32).toString('base64'),deviceName:'CI'};
  const first=await req('POST','/v1/vpn/requests',payload,a.accessToken);assert.equal(first.statusCode,201);
  const retry=await req('POST','/v1/vpn/requests',payload,a.accessToken);assert.equal(retry.statusCode,200);assert.equal(retry.json().id,first.json().id);
  const conflict=await req('POST','/v1/vpn/requests',payload,b.accessToken);assert.equal(conflict.statusCode,409);assert.equal(conflict.json().id,undefined);
  const own=(await req('GET','/v1/vpn/requests',null,a.accessToken)).json().requests;
  assert.equal(own.length,1);assert.equal(own[0].publicKey,payload.publicKey);
  assert.equal((await req('GET','/v1/vpn/requests',null,b.accessToken)).json().requests.length,0);
 }finally{await app.close();await pool.query('DELETE FROM accounts WHERE username=ANY($1::text[])',[names]);await pool.query('DELETE FROM vpn_servers WHERE id=$1',[id]);await pool.end();}
});
