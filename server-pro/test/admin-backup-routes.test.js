import {test} from 'node:test';
import assert from 'node:assert/strict';
import Fastify from 'fastify';
import {registerBackupRoutes} from '../src/admin-backup-routes.js';
test('backup queue denies non-A+ and requires OTP and fixed action',async()=>{
 const app=Fastify({ajv:{customOptions:{removeAdditional:false,coerceTypes:false}}});
 const pool={query:async()=>{throw Error('must not access DB');}};
 const requireAdmin=async req=>{req.account={role:req.headers['x-test-role']||'admin',mfa_enabled:true};};
 registerBackupRoutes(app,pool,{requireAdmin,passwordWork:async()=>{throw Error('must not verify');},factor:async()=>{throw Error('must not verify');}});
 const url='/v1/admin/infrastructure/backup-jobs';
 const payload={action:'create_backup',reason:'test request',currentPassword:'test password',otp:'123456'};
 try{
  assert.equal((await app.inject({method:'GET',url})).statusCode,403);
  assert.equal((await app.inject({method:'POST',url,payload})).statusCode,403);
  const headers={'x-test-role':'superadmin'};
  assert.equal((await app.inject({method:'POST',url,headers,payload:{...payload,action:'restart'}})).statusCode,400);
  assert.equal((await app.inject({method:'POST',url,headers,payload:{...payload,path:'/tmp'}})).statusCode,400);
  const {otp,...withoutOtp}=payload;
  assert.equal((await app.inject({method:'POST',url,headers,payload:withoutOtp})).statusCode,400);
 }finally{await app.close();}
});

test('control queue refuses arbitrary commands, missing OTP and non-A+ users',async()=>{
 const app=Fastify({ajv:{customOptions:{removeAdditional:false,coerceTypes:false}}});
 const pool={query:async()=>{throw Error('must not access DB');}};
 registerBackupRoutes(app,pool,{requireAdmin:async req=>{req.account={role:req.headers['x-role']||'admin',mfa_enabled:req.headers['x-mfa']==='1'};},passwordWork:async()=>{throw Error('must not verify');},factor:async()=>{throw Error('must not verify');}});
 const url='/v1/admin/infrastructure/control-jobs';
 const payload={action:'refresh_metrics',reason:'test request',currentPassword:'test password',otp:'123456'};
 const headers={'x-role':'superadmin','x-mfa':'1'};
 try{
  assert.equal((await app.inject({method:'GET',url})).statusCode,403);
  assert.equal((await app.inject({method:'POST',url,payload})).statusCode,403);
  assert.equal((await app.inject({method:'POST',url,headers:{'x-role':'superadmin'},payload})).statusCode,403);
  for(const action of ['restart','stop_vpn','create_backup','__proto__'])assert.equal((await app.inject({method:'POST',url,headers,payload:{...payload,action}})).statusCode,400);
  for(const extra of [{unit:'docker.service'},{command:'id'},{args:['restart']}])assert.equal((await app.inject({method:'POST',url,headers,payload:{...payload,...extra}})).statusCode,400);
  const {otp,...withoutOtp}=payload;
  assert.equal((await app.inject({method:'POST',url,headers,payload:withoutOtp})).statusCode,400);
 }finally{await app.close();}
});

test('control queue checks session, cooldown and fresh factor before committing a job',async()=>{
 const app=Fastify();const calls=[];let failure=null,active=false;
 const actor={id:'a0000000-0000-4000-8000-000000000001',role:'superadmin',mfa_enabled:true,session_id:'a0000000-0000-4000-8000-000000000002'};
 const client={query:async(sql,params)=>{
  calls.push({sql,params});
  if(sql.includes('SELECT role,disabled'))return {rows:[{role:'superadmin',disabled:false,password_hash:'fixture',mfa_secret:'fixture'}]};
  if(sql.includes('SELECT id FROM sessions'))return {rowCount:1};
  if(sql.includes('SELECT 1 FROM server_backup_jobs'))return {rowCount:active?1:0};
  return {rows:[],rowCount:1};
 },release(){}};
 const pool={query:async()=>({rows:[{password_hash:'fixture'}]}),connect:async()=>client};
 registerBackupRoutes(app,pool,{requireAdmin:async req=>{req.account=actor;},passwordWork:async()=>({value:true}),factor:async()=>failure,operations:async()=>({state:'fresh',checks:[{name:'abysscore-backup-worker.timer',state:'ok'}]})});
 const submit=()=>app.inject({method:'POST',url:'/v1/admin/infrastructure/control-jobs',headers:{authorization:'Bearer '+'a'.repeat(43)},payload:{action:'refresh_metrics',reason:'fixture',currentPassword:'fixture password',otp:'123456'}});
 try{
  failure={status:403,error:'invalid_otp'};
  assert.equal((await submit()).statusCode,403);
  assert.ok(!calls.some(c=>c.sql.startsWith('INSERT INTO server_backup_jobs')));
  assert.equal(calls.at(-1).sql,'COMMIT');
  failure=null;active=true;
  assert.equal((await submit()).statusCode,409);
  assert.equal(calls.at(-1).sql,'ROLLBACK');
  active=false;
  assert.equal((await submit()).statusCode,202);
  const inserted=calls.find(c=>c.sql.startsWith('INSERT INTO server_backup_jobs'));
  assert.equal(inserted.params.at(-1),'refresh_metrics');
  assert.equal(inserted.params[2],actor.session_id);
  assert.equal(calls.at(-1).sql,'COMMIT');
 }finally{await app.close();}
});
