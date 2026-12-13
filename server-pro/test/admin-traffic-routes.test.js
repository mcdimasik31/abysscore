import {test} from 'node:test';
import assert from 'node:assert/strict';
import Fastify from 'fastify';
import {registerTrafficRoutes} from '../src/admin-traffic-routes.js';
test('traffic routes require A+ with 2FA and preserve exact totals',async()=>{
 const app=Fastify({ajv:{customOptions:{removeAdditional:false,coerceTypes:false}}});
 const id='a0000000-0000-4000-8000-000000000001';
 const calls=[];
 const pool={query:async(sql,params)=>{calls.push({sql,params});if(sql.includes('FROM accounts'))return {rows:[{id}]};if(sql.includes('FROM vpn_traffic_daily'))return {rows:[{day:'2026-12-12',protocol:'WireGuard',rx:'9007199254740993',tx:'2',intervals:1},{day:'2026-12-12',protocol:'AmneziaWG',rx:'3',tx:'4',intervals:1}]};return {rows:[]};}};
 registerTrafficRoutes(app,pool,{requireAdmin:async req=>{req.account={role:req.headers['x-role']||'user',mfa_enabled:req.headers['x-mfa']==='1'};}});
 const url='/v1/admin/accounts/'+id+'/traffic';
 try{
  for(const headers of [{},{'x-role':'admin','x-mfa':'1'},{'x-role':'superadmin'}])assert.equal((await app.inject({url,headers})).statusCode,403);
  assert.equal(calls.length,0);
  const headers={'x-role':'superadmin','x-mfa':'1'};
  assert.equal((await app.inject({url:url+'?range=bad',headers})).statusCode,400);
  const response=await app.inject({url:url+'?range=7d',headers});
  assert.equal(response.statusCode,200);
  assert.deepEqual(response.json().totals,{rx:'9007199254740996',tx:'6',intervals:2});
  assert.deepEqual(calls[1].params,[id,7]);
 }finally{await app.close();}
});
