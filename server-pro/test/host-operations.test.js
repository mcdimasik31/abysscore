import {test} from 'node:test';
import assert from 'node:assert/strict';
import {sanitizeOperations,readOperations} from '../src/host-operations.js';
import {sanitizePeers} from '../src/host-metrics.js';
const now=1800000000;
test('operations are bounded, stale and allowlisted',()=>{
 const raw={version:1,sampledAt:now,checks:{api_http:'ok',disk:'bad',private:'secret'},events:[{at:now,check:'api_http',state:'failed',message:'secret'},{at:now,check:'private',state:'ok'},{at:now+10,check:'disk',state:'ok'}],revision:{checkout:'a'.repeat(40),cachedOriginMain:'secret'},secret:'hidden'};
 const o=sanitizeOperations(raw,now);
 assert.deepEqual(o.checks,[{name:'api_http',state:'ok'},{name:'disk',state:'unknown'}]);
 assert.deepEqual(o.events,[{at:now,check:'api_http',state:'failed'}]);
 assert.equal(o.revision.cachedOriginMain,null);
 assert.equal(o.secret,undefined);
 assert.equal(sanitizeOperations(raw,now+121).state,'stale');
 assert.equal(sanitizeOperations({...raw,sampledAt:now+6},now).state,'stale');
});
test('peer counters strip keys, reject duplicates and malformed values',()=>{
 const id='a'.repeat(24);
 const out=sanitizePeers([{id,rxBytes:1,txBytes:2,lastHandshakeAt:now-5,key:'secret',ip:'secret'},{id,rxBytes:99,txBytes:99},{id:'b'.repeat(24),rxBytes:-1,txBytes:1}],now);
 assert.deepEqual(out,[{id,rxBytes:1,txBytes:2,lastHandshakeAt:now-5}]);
});
test('missing diagnostics degrade safely',async()=>assert.deepEqual(await readOperations('/nonexistent/operations.json'),{state:'unavailable'}));

test('manual backup requires fresh enabled worker',async()=>{
 const {backupWorkerReady}=await import('../src/admin-backup-routes.js');
 assert.equal(backupWorkerReady({state:'fresh',checks:[{name:'abysscore-backup-worker.timer',state:'ok'}]}),true);
 assert.equal(backupWorkerReady({state:'stale',checks:[]}),false);
 assert.equal(backupWorkerReady({state:'fresh',checks:[{name:'abysscore-backup-worker.timer',state:'unknown'}]}),false);
});
