import {test} from 'node:test';
import assert from 'node:assert/strict';
import Fastify from 'fastify';
import {alertCandidates} from '../src/server-alerts.js';
import {registerAlertRoutes} from '../src/admin-alert-routes.js';
test('alerts classify recovery, failures and backup without leaking source fields',()=>{
 const now=1800000000000,t=now/1000;
 const ops={state:'fresh',events:[{check:'api_http',state:'failed',at:t-5,secret:'ignore'},{check:'ssl_file',state:'ok',at:t-1},{check:'abysscore-restore.timer',state:'unknown',at:t-1}]};
 const host={state:'fresh',lastBackupAt:t-60};
 const sec={totals:[{category:'login',outcome:'unauthorized',count:10}]};
 const jobs=[{id:'one',action:'verify_backup',status:'succeeded',finished_at:new Date(now-1),reason:'private'}];
 const a=alertCandidates(ops,host,sec,jobs,now);
 assert.deepEqual(a.map(e=>e.category),['infrastructure','ssl','backup','security','operations']);
 assert.equal(a[0].severity,'critical');assert.equal(a[1].severity,'recovery');
 assert.deepEqual(a.map(e=>e.key),alertCandidates(ops,host,sec,jobs,now+1000).map(e=>e.key));
 assert.ok(!JSON.stringify(a).includes('private'));assert.ok(!JSON.stringify(a).includes('secret'));
});
test('alert endpoints require A+ MFA, scope reads and reject invalid IDs/categories',async()=>{
 const app=Fastify({ajv:{customOptions:{removeAdditional:false,coerceTypes:false}}});
 const calls=[];
 const pool={query:async(sql,params)=>{calls.push({sql,params});return {rows:sql.includes('count(*)')?[{unread:2}]:sql.includes('SELECT muted')?[{muted:['ssl']}]:[]};}};
 registerAlertRoutes(app,pool,{requireAdmin:async req=>{req.account={id:'fixture',role:req.headers['x-role']||'admin',mfa_enabled:req.headers['x-mfa']==='1'};}});
 const url='/v1/admin/alerts',headers={'x-role':'superadmin','x-mfa':'1'};
 try{
  assert.equal((await app.inject({url})).statusCode,403);
  assert.equal((await app.inject({url,headers:{'x-role':'superadmin'}})).statusCode,403);
  assert.equal(calls.length,0);
  assert.equal((await app.inject({method:'POST',url:url+'/read',headers,payload:{id:'9223372036854775808'}})).statusCode,400);
  assert.equal((await app.inject({method:'POST',url:url+'/read',headers,payload:{id:'1',through:'2'}})).statusCode,400);
  assert.equal((await app.inject({method:'PUT',url:url+'/preferences',headers,payload:{muted:['arbitrary']}})).statusCode,400);
  assert.equal((await app.inject({method:'POST',url:url+'/read',headers,payload:{through:'42'}})).statusCode,200);
  assert.deepEqual(calls.find(c=>c.sql.startsWith('INSERT INTO server_alert_reads')).params,['fixture',['ssl'],null,'42']);
 }finally{await app.close();}
});

test('PostgreSQL deduplicates even after an inbox entry is pruned, and read receipts are personal',{skip:!process.env.DATABASE_URL},async()=>{
 const {createPool}=await import('../src/db.js');
 const {persistAlertEvents}=await import('../src/server-alerts.js');
 const {randomUUID}=await import('node:crypto');
 const pool=createPool();let client;
 try{
  client=await pool.connect();await client.query('BEGIN');
  const a=randomUUID(),b=randomUUID(),key='fixture:'+randomUUID();
  await client.query("INSERT INTO accounts(id,username,password_hash) VALUES($1,$2,'fixture'),($3,$4,'fixture')",[a,'a'+a.replaceAll('-','').slice(0,20),b,'b'+b.replaceAll('-','').slice(0,20)]);
  const e={key,category:'backup',severity:'info',kind:'backup_created',subject:'database',state:'succeeded',at:new Date().toISOString()};
  await persistAlertEvents(client,[e,e]);await persistAlertEvents(client,[e]);
  const {rows}=await client.query('SELECT id::text FROM server_alert_events WHERE event_key=$1',[key]);
  assert.equal(rows.length,1);
  await client.query('INSERT INTO server_alert_reads(account_id,event_id) VALUES($1,$2)',[a,rows[0].id]);
  const {rows:[receipt]}=await client.query('SELECT count(*)::int AS n FROM server_alert_reads WHERE account_id=$1 AND event_id=$2',[b,rows[0].id]);
  assert.equal(receipt.n,0);
  await client.query('DELETE FROM server_alert_events WHERE event_key=$1',[key]);
  await persistAlertEvents(client,[e]);
  const {rows:[gone]}=await client.query('SELECT count(*)::int AS n FROM server_alert_events WHERE event_key=$1',[key]);
  assert.equal(gone.n,0);
 }finally{if(client){await client.query('ROLLBACK');client.release();}await pool.end();}
});
