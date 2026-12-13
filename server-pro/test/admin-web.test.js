import {test} from 'node:test';
import assert from 'node:assert/strict';
import Fastify from 'fastify';
import {registerAdminWeb} from '../src/admin-web.js';
import {readFile} from 'node:fs/promises';
import {Script} from 'node:vm';
test('fixed admin assets and restrictive security headers',async()=>{
 const app=Fastify();
 try{
  await registerAdminWeb(app);
  const page=await app.inject('/admin/');
  assert.equal(page.statusCode,200);assert.match(page.headers['content-security-policy'],/frame-ancestors 'none'/);
  assert.match(page.headers['content-security-policy'],/script-src 'self'/);
  assert.equal(page.headers['x-frame-options'],'DENY');
  assert.match(page.body,/\/admin\/app\.js/);
  assert.equal((await app.inject('/admin/style.css')).statusCode,200);
  assert.equal((await app.inject('/admin/app.js')).statusCode,200);
  assert.equal((await app.inject('/admin/secret')).statusCode,404);
  assert.equal((await app.inject('/admin')).statusCode,302);
 }finally{await app.close();}
});
test('browser script parses and avoids persistent token storage and HTML injection sinks',async()=>{
 const source=await readFile(new URL('../admin-web/app.js',import.meta.url),'utf8');
 assert.doesNotThrow(()=>new Script(source));
 assert.doesNotMatch(source,/\b(?:localStorage|sessionStorage|innerHTML|outerHTML|insertAdjacentHTML|eval)\b/);
 assert.match(source,/textContent/);
});
