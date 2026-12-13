import {test} from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes,randomUUID} from 'node:crypto';
import {NodeLease} from '../src/node-lease.js';
import {createGuard,readSettings} from '../src/node-agent.js';
const key=()=>randomBytes(32).toString('base64');
test('lease cannot renew after old deadline, timeouts bounded',()=>{
 let now=1000;const lease=new NodeLease(()=>now);
 const cycle=lease.begin();assert.equal(cycle.timeout(15000),15000);
 now=11000;lease.confirm(cycle,120);assert.equal(lease.remaining(),110000);
 now=119000;const next=lease.begin();assert.equal(next.timeout(15000),2000);
 now=121000;assert.throws(()=>next.timeout(15000));assert.throws(()=>lease.confirm(next,120));assert.ok(lease.expired());
});
function fixture(){
 let now=0,mode='ok';
 const settings={origin:'https://example.test',token:randomBytes(32).toString('base64url'),name:'abyss0',command:'wg',provision:true,failClosed:true,expectedKey:key(),pool:'10.90.4'};
 const peer={id:randomUUID(),publicKey:key(),address:'10.90.4.2/32',desired:'present'};
 const peers=new Map(),run=async(cmd,args)=>{
  assert.equal(cmd,'wg');assert.equal(args[1],settings.name);
  if(args[0]==='show')return {stdout:args[2]==='public-key'?settings.expectedKey:args[2]==='peers'?[...peers.keys()].join('\n'):[...peers].map(([k,v])=>k+'\t'+v).join('\n')};
  for(let i=2;i<args.length;){
   assert.equal(args[i],'peer');
   if(args[i+2]==='remove'){peers.delete(args[i+1]);i+=3;}
   else if(args[i+2]==='allowed-ips'){peers.set(args[i+1],args[i+3]);i+=4;}
   else throw Error('Unexpected command');
  }
  return {stdout:''};
 };
 const send=async(url)=>{
  if(mode==='offline')throw Error('offline');
  if(mode==='denied')return {ok:false,status:401};
  const data=url.endsWith('/heartbeat')?{mode:'observe_only',health:'online',reserved:0}:url.endsWith('/plan')?{mode:'wireguard_provision_v1',pool:settings.pool,leaseSeconds:120,peers:[peer]}:{accepted:mode==='partial'?0:1};
  return {ok:true,json:async()=>data};
 };
 return {guard:createGuard(settings,{clock:()=>now,run,send}),peers,peer,setTime:v=>now=v,setMode:v=>mode=v};
}
test('guard clears inherited peers, retains confirmed peers briefly offline and purges at expiry',async()=>{
 const f=fixture();f.peers.set(f.peer.publicKey,f.peer.address);
 await f.guard.purge();assert.equal(f.peers.size,0);
 await f.guard.tick();assert.equal(f.peers.size,1);
 f.setMode('offline');f.setTime(30000);await assert.rejects(f.guard.tick());assert.equal(f.peers.size,1);
 f.setTime(120000);await assert.rejects(f.guard.tick());assert.equal(f.peers.size,0);
 f.setMode('ok');await f.guard.tick();assert.equal(f.peers.size,1);
});
test('guard clears on incomplete ack and explicit auth rejection',async()=>{
 const f=fixture();await f.guard.purge();await f.guard.tick();assert.equal(f.peers.size,1);
 f.setMode('partial');await assert.rejects(f.guard.tick());assert.equal(f.peers.size,0);
 f.setMode('ok');await f.guard.tick();f.setMode('denied');await assert.rejects(f.guard.tick());assert.equal(f.peers.size,0);
});
test('fail-closed cannot be enabled in observe-only mode',()=>{
 assert.throws(()=>readSettings({ABYSSCORE_API_URL:'https://example.test',ABYSSCORE_NODE_TOKEN:randomBytes(32).toString('base64url'),ABYSSCORE_INTERFACE:'abyss0',ABYSSCORE_FAIL_CLOSED:'true'}));
});
