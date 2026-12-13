import {test} from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes,randomUUID} from 'node:crypto';
import {connectionParameters} from '../src/connection-parameters.js';
const key=()=>randomBytes(32).toString('base64');
test('only fresh authorized public parameters, reject incomplete node',()=>{
 const row={id:randomUUID(),server_id:randomUUID(),public_key:key(),server_public_key:key(),protocol:'WireGuard',
  enabled:true,provision_enabled:true,revoked:false,health:'online',confirmed_state:'present',
  confirmed_at:new Date(),health_checked_at:new Date(),pool_prefix:'10.90.4',slot:2,
  endpoint_ipv4:'192.0.2.1',endpoint_port:51820,dns_ipv4:'10.90.4.1',private_key:'never expose'};
 const result=connectionParameters(row);
 assert.equal(result.address,'10.90.4.2/32');assert.equal(result.endpoint,'192.0.2.1:51820');
 assert.equal(result.clientPublicKey,row.public_key);assert.equal(result.private_key,undefined);
 for(const patch of [{revoked:true},{enabled:false},{provision_enabled:false},{health:'offline'},
  {confirmed_at:new Date(Date.now()-121000)},{health_checked_at:new Date(Date.now()-121000)},
  {confirmed_at:'invalid'},{health_checked_at:new Date(Date.now()+60000)},
  {endpoint_ipv4:'0.0.0.0'},{endpoint_ipv4:'127.0.0.1'},{endpoint_ipv4:'224.0.0.1'},{dns_ipv4:'169.254.1.1'},
  {endpoint_ipv4:null},{endpoint_port:0},{dns_ipv4:'bad\nkey'},{protocol:'AmneziaWG'}])
  assert.equal(connectionParameters({...row,...patch}),null);
});
