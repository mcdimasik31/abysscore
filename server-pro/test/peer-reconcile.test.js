import {test} from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes,randomUUID} from 'node:crypto';
import {reconcile,purgeDedicatedPeers} from '../src/peer-reconcile.js';
const key=()=>randomBytes(32).toString('base64');
const settings={command:'wg',name:'abyss0',provision:true,expectedKey:key(),pool:'10.90.4'};
const peer={id:randomUUID(),publicKey:key(),address:'10.90.4.2/32',desired:'present'};
const plan={mode:'wireguard_provision_v1',pool:settings.pool,peers:[peer]};
function fake(initial=[]){
  const peers=new Map(initial),writes=[];
  return {peers,writes,run:async(cmd,args)=>{
    assert.equal(cmd,'wg');assert.equal(args[1],settings.name);
    if(args[0]==='show')return {stdout:args[2]==='public-key'?settings.expectedKey:[...peers].map(([k,v])=>k+'\t'+v).join('\n')};
    writes.push(args);
    for(let i=2;i<args.length;){
      assert.equal(args[i],'peer');
      if(args[i+2]==='remove'){peers.delete(args[i+1]);i+=3;}
      else if(args[i+2]==='allowed-ips'){peers.set(args[i+1],args[i+3]);i+=4;}
      else throw Error('Unexpected command');
    }
    return {stdout:''};
  }};
}
test('reconcile adds, verifies, repeats idempotently and removes',async()=>{
 const node=fake();
 assert.deepEqual(await reconcile(settings,plan,node.run),[{id:peer.id,state:'present'}]);
 assert.equal(node.peers.get(peer.publicKey),peer.address);
 await reconcile(settings,plan,node.run);assert.equal(node.writes.length,1);
 const remove={...plan,peers:[{...peer,desired:'absent'}]};
 assert.deepEqual(await reconcile(settings,remove,node.run),[{id:peer.id,state:'absent'}]);
 assert.equal(node.peers.size,0);assert.equal(node.writes.length,2);
});
test('refuses unmanaged peers, route mismatch, wrong pool and disabled mode',async()=>{
 for(const node of [fake([[key(),peer.address]]),fake([[peer.publicKey,'0.0.0.0/0']])]){
   await assert.rejects(reconcile(settings,plan,node.run));assert.equal(node.writes.length,0);
 }
 const node=fake();
 await assert.rejects(reconcile({...settings,provision:false},plan,node.run));
 await assert.rejects(reconcile(settings,{...plan,peers:[{...peer,address:'10.90.5.2/32'}]},node.run));
 assert.equal(node.writes.length,0);
});

test('exclusive purge removes all validated peers in one batch, refuses unexpected routes',async()=>{
 const second={...peer,id:randomUUID(),publicKey:key(),address:'10.90.4.3/32'};
 const node=fake([[peer.publicKey,peer.address],[second.publicKey,second.address]]);
 assert.equal(await purgeDedicatedPeers({...settings,failClosed:true},node.run),2);
 assert.equal(node.peers.size,0);assert.equal(node.writes.length,1);
 const unsafe=fake([[peer.publicKey,'0.0.0.0/0']]);
 await assert.rejects(purgeDedicatedPeers({...settings,failClosed:true},unsafe.run));
 assert.equal(unsafe.writes.length,0);
 await assert.rejects(purgeDedicatedPeers(settings,node.run));
});
test('batch reconciliation adds multiple peers in one write',async()=>{
 const second={...peer,id:randomUUID(),publicKey:key(),address:'10.90.4.3/32'};
 const node=fake();
 const result=await reconcile(settings,{...plan,peers:[peer,second]},node.run);
 assert.equal(result.length,2);assert.equal(node.peers.size,2);assert.equal(node.writes.length,1);
});
