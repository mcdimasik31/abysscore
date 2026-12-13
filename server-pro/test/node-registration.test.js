import {test} from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';
import {registrationSettings} from '../src/node-registration.js';
import {checkNewNode} from '../src/check-node.js';
const key=randomBytes(32).toString('base64');
const env={NODE_NAME:'Test',NODE_CITY:'Test',NODE_COUNTRY:'DE',NODE_INTERFACE:'abyss0',NODE_PUBLIC_KEY:key,NODE_POOL:'10.90.4',NODE_ENDPOINT_IPV4:'192.0.2.1',NODE_ENDPOINT_PORT:'51820',NODE_DNS_IPV4:'10.90.4.1',NODE_PROVISION:'true'};
test('new provisioned node registration requires disabled dedicated WireGuard identity',()=>{
 assert.equal(registrationSettings(env).provision,true);
 assert.equal(registrationSettings(env).enabled,false);
 for(const overrides of [{NODE_ENABLE:'true'},{NODE_PROTOCOL:'AmneziaWG'},{NODE_INTERFACE:'wg0'},{NODE_ENDPOINT_IPV4:''},{NODE_PROVISION:'yes'}]){
  assert.throws(()=>registrationSettings({...env,...overrides}));
 }
 assert.equal(registrationSettings({...env,NODE_PROVISION:'false'}).provision,false);
});
test('new node preflight is read-only and refuses mismatched or occupied interfaces',async()=>{
 const settings={command:'wg',name:'abyss0',pool:'10.90.4',expectedKey:key};
 let peers='',port='51820',address='10.90.4.1',forwarding='1';
 const run=async(cmd,args)=>{
  if(cmd==='wg'){assert.equal(args[0],'show');assert.equal(args[1],'abyss0');return {stdout:{'public-key':key,peers,'listen-port':port}[args[2]]};}
  if(cmd==='ip'){assert.deepEqual(args,['-j','address','show','dev','abyss0']);return {stdout:JSON.stringify([{ifname:'abyss0',flags:['UP'],addr_info:[{family:'inet',local:address,prefixlen:24}]}])};}
  assert.equal(cmd,'sysctl');assert.deepEqual(args,['-n','net.ipv4.ip_forward']);return {stdout:forwarding};
 };
 assert.equal((await checkNewNode(settings,51820,run)).empty,true);
 peers=key;await assert.rejects(checkNewNode(settings,51820,run));peers='';
 port='1234';await assert.rejects(checkNewNode(settings,51820,run));port='51820';
 address='10.90.5.1';await assert.rejects(checkNewNode(settings,51820,run));address='10.90.4.1';
 forwarding='0';await assert.rejects(checkNewNode(settings,51820,run));
});
