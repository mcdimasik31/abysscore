import {test} from 'node:test';
import assert from 'node:assert/strict';
import {proxyPolicy,canonicalIp} from '../src/proxy-policy.js';
import {makeApp} from '../src/app.js';
const secret='b'.repeat(64),peer='172.18.0.1';
const request=(ip,claimed,proof=secret)=>({ip,headers:{'x-forwarded-for':'203.0.113.99','x-abysscore-client-ip':claimed,'x-abysscore-proxy-proof':proof}});
test('proxy must be an explicit private socket peer with separate proof',()=>{
 const policy=proxyPolicy({ABYSSCORE_PROXY_PEER:peer,ABYSSCORE_PROXY_SECRET:secret});
 assert.equal(policy.key(request(peer,'192.0.2.1')),'192.0.2.1');
 assert.equal(policy.key(request('::ffff:172.18.0.1','2001:0db8::1')),'2001:db8::1');
 assert.equal(policy.key(request('172.18.0.2','192.0.2.1')),'172.18.0.2');
 assert.equal(policy.key(request(peer,'192.0.2.1','c'.repeat(64))),peer);
 assert.equal(policy.key(request(peer,'192.0.2.1, 192.0.2.2')),peer);
 assert.equal(proxyPolicy({}).key(request(peer,'192.0.2.1')),peer);
 assert.equal(canonicalIp('::ffff:c000:201'),'192.0.2.1');
 for(const raw of ['0.0.0.0','172.18.0.0/16','8.8.8.8','*'])assert.throws(()=>proxyPolicy({ABYSSCORE_PROXY_PEER:raw,ABYSSCORE_PROXY_SECRET:secret}));
 assert.throws(()=>proxyPolicy({ABYSSCORE_PROXY_PEER:peer}));
});
test('Fastify rate limits separate verified clients, ignore forwarded claims from others',async()=>{
 process.env.ABYSSCORE_PROXY_PEER=peer;process.env.ABYSSCORE_PROXY_SECRET=secret;
 let app;
 try{
  app=await makeApp({});
  const send=(ip,claimed,proof)=>app.inject({method:'POST',url:'/v1/auth/register',remoteAddress:ip,headers:request(ip,claimed,proof).headers,payload:{}});
  for(let i=0;i<5;i++)assert.equal((await send(peer,'192.0.2.1',secret)).statusCode,400);
  assert.equal((await send(peer,'192.0.2.1',secret)).statusCode,429);
  assert.equal((await send(peer,'192.0.2.2',secret)).statusCode,400);
  for(let i=1;i<=5;i++)assert.equal((await send('172.18.0.2','198.51.100.'+i,secret)).statusCode,400);
  assert.equal((await send('172.18.0.2','198.51.100.6',secret)).statusCode,429);
 }finally{
  if(app)await app.close();delete process.env.ABYSSCORE_PROXY_PEER;delete process.env.ABYSSCORE_PROXY_SECRET;
 }
});
