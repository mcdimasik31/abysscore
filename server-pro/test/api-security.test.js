import {test} from 'node:test';
import assert from 'node:assert/strict';
import {AttemptBudget,SecurityJournal} from '../src/api-security.js';
test('identity attempts are bounded; active entries not evicted under capacity pressure',()=>{
 let now=0;const b=new AttemptBudget({limit:2,windowMs:1000,capacity:2,clock:()=>now});
 assert.equal(b.admit('one').allowed,true);assert.equal(b.admit('one').allowed,true);
 assert.equal(b.admit('one').allowed,false);assert.equal(b.admit('two').allowed,true);
 assert.equal(b.admit('three').allowed,false);assert.equal(b.entries.size,2);
 now=1000;assert.equal(b.admit('three').allowed,true);assert.ok(b.entries.size<=2);
});
test('journal records only fixed aggregates, prunes expired minutes and ignores success',()=>{
 let now=3600000;const j=new SecurityJournal(()=>now);
 j.record('/v1/auth/login',401);j.record('/v1/auth/login',401);
 j.record('/v1/access/activate',429);j.record('/v1/vpn/requests/:id',200);
 j.record('/admin/',403);
 assert.deepEqual(j.snapshot().totals,[{category:'login',outcome:'unauthorized',count:2},{category:'activation',outcome:'limited',count:1}]);
 now+=3600000;assert.equal(j.snapshot().events.length,0);
});
