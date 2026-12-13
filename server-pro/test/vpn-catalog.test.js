import {test} from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes,randomUUID} from 'node:crypto';
import {createPool} from '../src/db.js';
import {makeApp} from './fixtures/legacy-app.js';
test('catalog visibility, authenticated enrollment and account isolation',{skip:!process.env.DATABASE_URL},async()=>{
 const pool=createPool(),app=await makeApp(pool);
 const names=[1,2].map(n=>'vpn_'+n+'_'+randomBytes(6).toString('hex'));
 const server=randomUUID(),hidden=randomUUID();
 const req=(method,url,payload,token)=>app.inject({method,url,...(payload?{payload}:{}),headers:token?{authorization:'Bearer '+token}:{}});
 try{
  await pool.query("INSERT INTO vpn_servers(id,name,country_code,city,protocol,enabled,accepting_requests) VALUES($1,'CI server','DE','Test','WireGuard',true,true),($2,'hidden','DE','Test','WireGuard',false,false)",[server,hidden]);
  const password='unique test password';
  const [a,b]=await Promise.all(names.map(async username=>(await req('POST','/v1/auth/register',{username,password})).json()));
  assert.equal((await req('GET','/v1/vpn/servers')).statusCode,401);
  const catalog=(await req('GET','/v1/vpn/servers',null,a.accessToken)).json().servers;
  assert.ok(catalog.some(s=>s.id===server&&s.health==='unknown'));assert.ok(!catalog.some(s=>s.id===hidden));
  const payload={serverId:server,publicKey:randomBytes(32).toString('base64'),deviceName:'CI'};
  assert.equal((await req('POST','/v1/vpn/requests',{...payload,serverId:hidden},a.accessToken)).statusCode,409);
  const created=await req('POST','/v1/vpn/requests',payload,a.accessToken);assert.equal(created.statusCode,201);
  const id=created.json().id;assert.equal(created.json().status,'pending');
  assert.equal((await req('GET','/v1/vpn/requests',null,b.accessToken)).json().requests.length,0);
  assert.equal((await req('DELETE','/v1/vpn/requests/'+id,null,b.accessToken)).statusCode,204);
  assert.equal((await req('GET','/v1/vpn/requests',null,a.accessToken)).json().requests.length,1);
  assert.equal((await req('DELETE','/v1/vpn/requests/'+id,null,a.accessToken)).statusCode,204);
  assert.equal((await req('GET','/v1/vpn/requests',null,a.accessToken)).json().requests.length,0);
 }finally{await app.close();await pool.query('DELETE FROM accounts WHERE username=ANY($1::text[])',[names]);await pool.query('DELETE FROM vpn_servers WHERE id=ANY($1::uuid[])',[[server,hidden]]);await pool.end();}
});
