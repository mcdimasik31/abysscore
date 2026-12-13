import {test} from 'node:test';
import assert from 'node:assert/strict';
import {sanitizeHost,readHostMetrics,sanitizeHistory,readHostHistory} from '../src/host-metrics.js';
const now=1800000000;
test('host metrics whitelist, thresholds and stale state',()=>{
 const raw={version:1,sampledAt:now-10,cpuPercent:95,memory:{totalBytes:100,availableBytes:5},disk:{totalBytes:100,usedBytes:90},certificateExpiresAt:now+60,lastBackupAt:now-100000,secret:'never publish',containers:[{name:'backend-api-1',status:'exited',health:'none',restarts:1,secret:'hidden'},{name:'unexpected-secret',status:'running'}]};
 const h=sanitizeHost(raw,now);
 assert.equal(h.state,'fresh');
 assert.equal(h.containers.length,1);
 assert.equal(h.containers[0].secret,undefined);
 assert.equal(h.secret,undefined);
 for(const a of ['cpu_high','memory_low','disk_high','certificate_expiring','backup_missing_or_old','core_container_unavailable'])assert.ok(h.alerts.includes(a));
 assert.equal(sanitizeHost({...raw,sampledAt:now-121},now).state,'stale');
 assert.equal(sanitizeHost({...raw,sampledAt:now+60},now).state,'stale');
 assert.equal(sanitizeHost({...raw,cpuPercent:'fake'},now).cpuPercent,null);
});
test('unmounted host metrics degrade safely',async()=>assert.deepEqual(await readHostMetrics('/nonexistent/host.json'),{state:'unavailable'}));

test('history rejects malformed points, strips extras and preserves missing samples',()=>{
 const raw={version:1,sampledAt:now,ranges:{'24h':[
  {t:now-600,cpu:12,ram:30,disk:50,rx:2048,tx:null,secret:'hidden'},
  {t:now,cpu:110,ram:40,disk:50,rx:-1,tx:32},
  {t:now,cpu:99},{t:now+300,cpu:1},{t:now-1,cpu:1}]}};
 const h=sanitizeHistory(raw,'24h',now);
 assert.equal(h.state,'fresh');
 assert.equal(h.points.length,2);
 assert.equal(h.points[0].secret,undefined);
 assert.equal(h.points[1].cpu,null);
 assert.equal(h.points[1].rx,null);
 assert.equal(h.points[1].t-h.points[0].t,600);
 assert.equal(sanitizeHistory(raw,'__proto__',now).state,'unavailable');
 assert.equal(sanitizeHistory(raw,'24h',now+901).state,'stale');
});
test('VPN and backup aggregates expose no peer keys or paths',()=>{
 const h=sanitizeHost({version:1,sampledAt:now,vpn:[{name:'WireGuard',state:'available',peers:3,recent:1,rxBytes:100,txBytes:200,publicKey:'secret'},{name:'unknown',state:'available'}],backups:{state:'available',count:1,totalBytes:8,recent:[{createdAt:now-1,bytes:8,path:'/secret'}]}},now);
 assert.equal(h.vpn.length,1);
 assert.equal(h.vpn[0].publicKey,undefined);
 assert.equal(h.vpn[0].recent,1);
 assert.equal(h.backups.recent[0].path,undefined);
});
test('missing history mount is safe',async()=>assert.deepEqual(await readHostHistory('24h','/nonexistent/history.json'),{state:'unavailable',points:[]}));
