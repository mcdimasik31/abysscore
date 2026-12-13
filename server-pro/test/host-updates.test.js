import {test} from 'node:test';
import assert from 'node:assert/strict';
import {sanitizeUpdates} from '../src/host-updates.js';
const base='a'.repeat(40),head='b'.repeat(40),now=1800000000;
const names=['Backend Alpha','Infrastructure Smoke','Android Alpha','Android AWG Experimental','Release Candidate'];
const sample={version:1,state:'available',checkedAt:now,base,head,checks:names.map((name,i)=>({name,state:'success',id:i+1})),comparison:{relation:'ahead',commits:[{sha:head,title:'Update',secret:'hidden'}]},latestRelease:{tag:'v1.0',publishedAt:'2026-12-12T00:00:00Z',url:'untrusted'}};
test('update metadata requires exact running revision, freshness and all checks',()=>{
 const ready=sanitizeUpdates(sample,base,now);
 assert.equal(ready.ready,true);assert.equal(ready.relation,'ahead');
 assert.deepEqual(ready.commits,[{sha:head,title:'Update'}]);
 assert.equal(ready.latestRelease.url,undefined);
 assert.equal(sanitizeUpdates(sample,'c'.repeat(40),now).relation,'unknown');
 assert.equal(sanitizeUpdates(sample,undefined,now).ready,false);
 assert.equal(sanitizeUpdates(sample,head,now).relation,'identical');
 assert.equal(sanitizeUpdates(sample,base,now+3901).state,'stale');
 assert.equal(sanitizeUpdates({...sample,checks:sample.checks.slice(1)},base,now).ready,false);
 assert.equal(sanitizeUpdates({...sample,comparison:{relation:'diverged'}},base,now).ready,false);
});
