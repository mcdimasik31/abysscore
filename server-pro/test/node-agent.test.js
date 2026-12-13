import {test} from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';
import {validPool,validInterface} from '../src/node-utils.js';
import {readSettings,inspect,heartbeat} from '../src/node-agent.js';
const key=randomBytes(32).toString('base64'),token=randomBytes(32).toString('base64url');
const settings=readSettings({ABYSSCORE_API_URL:'https://example.test',ABYSSCORE_NODE_TOKEN:token,ABYSSCORE_INTERFACE:'abyss0'});
test('address pools and strict interface names',()=>{
 assert.ok(validPool('10.9.4'));assert.ok(validPool('172.31.0'));assert.ok(validPool('192.168.9'));
 assert.equal(validPool('8.8.8'),false);assert.equal(validPool('10.01.1'),false);
 assert.equal(validInterface('wg0;id'),false);
 assert.throws(()=>readSettings({ABYSSCORE_API_URL:'http://example.test',ABYSSCORE_NODE_TOKEN:token,ABYSSCORE_INTERFACE:'wg0'}));
});
test('agent uses read-only argument lists, verifies output and does not send keys other than server public key',async()=>{
 const calls=[];const run=async(cmd,args)=>{calls.push([cmd,...args]);return {stdout:key+'\n'};};
 const result=await inspect(settings,run);
 assert.equal(result.healthy,true);assert.equal(result.peerCount,1);
 assert.deepEqual(calls,[['wg','show','abyss0','public-key'],['wg','show','abyss0','peers']]);
 const send=async(url,options)=>{
  assert.equal(url,'https://example.test/v1/agent/heartbeat');
  assert.equal(options.headers.Authorization,'Node '+token);assert.equal(options.redirect,'error');
  assert.equal(JSON.parse(options.body).publicKey,key);
  return {ok:true,json:async()=>({mode:'observe_only',health:'online',reserved:0})};
 };
 assert.equal((await heartbeat(settings,send,run)).health,'online');
 assert.equal((await inspect(settings,async()=>{throw Error('offline');})).healthy,false);
});
