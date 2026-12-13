import {test} from 'node:test';
import assert from 'node:assert/strict';
import {databaseReady,transientDatabaseError,runtimeSettings} from '../src/runtime.js';
import {makeApp} from '../src/app.js';

test('readiness handles unavailable and missing schema without returning secrets',async()=>{
 assert.equal(await databaseReady({query:async()=>({rows:[{ready:true}]})}),true);
 assert.equal(await databaseReady({query:async()=>({rows:[{ready:false}]})}),false);
 assert.equal(await databaseReady({query:async()=>{throw Error('private database details');}}),false);
});
test('runtime requires key in production and validates port',()=>{
 const env={DATABASE_URL:'postgresql://test',NODE_ENV:'production',MFA_ENCRYPTION_KEY:'a'.repeat(64)};
 assert.deepEqual(runtimeSettings(env),{host:'127.0.0.1',port:8080});
 assert.throws(()=>runtimeSettings({...env,MFA_ENCRYPTION_KEY:''}));
 assert.throws(()=>runtimeSettings({...env,PORT:'65536'}));
 assert.throws(()=>runtimeSettings({...env,PORT:'NaN'}));
 assert.throws(()=>runtimeSettings({...env,DATABASE_URL:''}));
});
test('database failure classification does not treat constraints or bugs as temporary',()=>{
 for(const code of ['08006','57P01','53300','57014','55P03','ECONNREFUSED'])assert.equal(transientDatabaseError({code}),true);
 for(const code of ['23505','42601','42P01','22000'])assert.equal(transientDatabaseError({code}),false);
 assert.equal(transientDatabaseError(new Error('timeout exceeded when trying to connect')),true);
});
test('HTTP liveness and readiness remain distinct on database outage',async()=>{
 let online=true;
 const pool={query:async()=>{if(!online)throw Object.assign(Error('sensitive database failure'),{code:'08006'});return {rows:[{ready:true}]};}};
 const app=await makeApp(pool);
 try{
  assert.equal((await app.inject('/health')).statusCode,200);
  online=false;
  const health=await app.inject('/health');
  assert.equal(health.statusCode,503);assert.deepEqual(health.json(),{status:'unavailable'});
  assert.equal((await app.inject('/live')).statusCode,200);
  const api=await app.inject({method:'GET',url:'/v1/me',headers:{authorization:'Bearer '+'a'.repeat(43)}});
  assert.equal(api.statusCode,503);assert.equal(api.headers['retry-after'],'5');
  assert.deepEqual(api.json(),{error:'service_unavailable'});
 }finally{await app.close();}
});
