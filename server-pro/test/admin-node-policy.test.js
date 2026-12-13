import {test} from 'node:test';
import assert from 'node:assert/strict';
import {allowedNodeAction} from '../src/admin-node-routes.js';
test('node actions enforce explicit state transitions',()=>{
 const active={enabled:true,accepting_requests:true,health:'online'};
 assert.equal(allowedNodeAction(active,'node_pause'),true);
 assert.equal(allowedNodeAction(active,'node_resume'),false);
 assert.equal(allowedNodeAction({...active,health:'maintenance',accepting_requests:false},'node_resume'),false);
 assert.equal(allowedNodeAction({...active,health:'maintenance'},'node_end_maintenance'),true);
 assert.equal(allowedNodeAction({...active,enabled:false},'node_enable'),true);
 assert.equal(allowedNodeAction(null,'node_enable'),false);
});
