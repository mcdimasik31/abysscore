import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { pathToFileURL } from 'node:url';
import { setTimeout as sleep } from 'node:timers/promises';
import { validInterface,validPublicKey,validPool } from './node-utils.js';
import { reconcile,purgeDedicatedPeers } from './peer-reconcile.js';
import { NodeLease } from './node-lease.js';
const execute=promisify(execFile);

export function readSettings(env=process.env) {
  const url=new URL(env.ABYSSCORE_API_URL||'');
  if(url.protocol!=='https:'||url.username||url.password||url.search||url.hash||url.pathname!=='/')throw new Error('HTTPS origin required');
  const token=env.ABYSSCORE_NODE_TOKEN||'',name=env.ABYSSCORE_INTERFACE||'';
  if(!/^[A-Za-z0-9_-]{43}$/.test(token)||!validInterface(name))throw new Error('Invalid node settings');
  const protocol=env.ABYSSCORE_PROTOCOL||'WireGuard';
  if(!['WireGuard','AmneziaWG'].includes(protocol))throw new Error('Invalid protocol');
  const provision=env.ABYSSCORE_PROVISION==='true',expectedKey=env.ABYSSCORE_EXPECTED_PUBLIC_KEY||'',pool=env.ABYSSCORE_POOL||'';
  if(provision&&(protocol!=='WireGuard'||!/^abyss[a-zA-Z0-9_-]{0,10}$/.test(name)||!validPublicKey(expectedKey)||!validPool(pool)))throw new Error('Invalid provisioning settings');
  const failClosed=env.ABYSSCORE_FAIL_CLOSED==='true';
  if(failClosed&&!provision)throw new Error('Fail-closed requires dedicated provisioning');
  return {origin:url.origin,token,name,command:protocol==='WireGuard'?'wg':'awg',provision,expectedKey,pool,failClosed};
}
export async function inspect(settings,run=execute) {
  try {
    const options={timeout:5000,maxBuffer:1024*1024,encoding:'utf8'};
    const key=(await run(settings.command,['show',settings.name,'public-key'],options)).stdout.trim();
    const peers=(await run(settings.command,['show',settings.name,'peers'],options)).stdout.trim();
    const entries=peers?peers.split(/\s+/):[];
    if(!validPublicKey(key)||entries.some(x=>!validPublicKey(x)))throw new Error('Invalid interface output');
    return {interfaceName:settings.name,healthy:true,publicKey:key,peerCount:entries.length,version:'0.9.9-rc.1'};
  }catch{return {interfaceName:settings.name,healthy:false,publicKey:'',peerCount:0,version:'0.9.9-rc.1'};}
}
export async function heartbeat(settings,send=fetch,run=execute,timeout=()=>15000) {
  const observation=await inspect(settings,run);
  const response=await send(settings.origin+'/v1/agent/heartbeat',{
    method:'POST',redirect:'error',signal:AbortSignal.timeout(timeout()),
    headers:{'Authorization':'Node '+settings.token,'Content-Type':'application/json'},
    body:JSON.stringify(observation)
  });
  if(!response.ok)throw Object.assign(new Error('Heartbeat rejected: '+response.status),{status:response.status});
  const result=await response.json();
  if(result.mode!=='observe_only')throw new Error('Unexpected agent mode');
  return result;
}
export async function provisionCycle(settings,send=fetch,run=execute,{timeout=()=>15000,beforeMutation=()=>{}}={}){
  if(!settings.provision)return;
  const identity={interfaceName:settings.name,publicKey:settings.expectedKey};
  async function post(path,payload){
    const response=await send(settings.origin+path,{method:'POST',redirect:'error',signal:AbortSignal.timeout(timeout()),
      headers:{'Authorization':'Node '+settings.token,'Content-Type':'application/json'},body:JSON.stringify(payload)});
    if(!response.ok)throw Object.assign(new Error('Provision request rejected'),{status:response.status});
    return response.json();
  }
  const plan=await post('/v1/agent/plan',identity);
  if(settings.failClosed&&plan.leaseSeconds!==120)throw new Error('Lease protocol unsupported');
  beforeMutation();
  const results=await reconcile(settings,plan,run);
  const ack=await post('/v1/agent/ack',{...identity,results});
  if(ack.accepted!==results.length)throw new Error('Incomplete acknowledgement');
  return {leaseSeconds:plan.leaseSeconds};
}

// All kernel writes are serialized by the one agent process; operator must use an OS lock.
export function createGuard(settings,{send=fetch,run=execute,clock=()=>performance.now()}={}){
  if(!settings.failClosed)throw new Error('Guard not enabled');
  const lease=new NodeLease(clock);
  let empty=false;
  async function purge(){
    lease.invalidate();empty=false;
    const count=await purgeDedicatedPeers(settings,run);
    empty=true;
    return count;
  }
  async function tick(){
    if(!empty&&lease.expired())await purge();
    const cycle=lease.begin();
    const bounded=(cmd,args,options)=>run(cmd,args,{...options,timeout:cycle.timeout(options.timeout)});
    let mutating=false;
    try{
      const result=await heartbeat(settings,send,bounded,()=>cycle.timeout(15000));
      if(!['online','maintenance'].includes(result.health))throw new Error('Interface not healthy');
      const confirmation=await provisionCycle(settings,send,bounded,{timeout:()=>cycle.timeout(15000),beforeMutation:()=>{mutating=true;empty=false;}});
      lease.confirm(cycle,confirmation.leaseSeconds);
      empty=false;
      return result;
    }catch(error){
      // A partial plan/ack may have installed peers without valid confirmation.
      // Explicit rejection, partial application, or expired lease forces immediate cleanup.
      if(mutating||lease.expired()||error.status===401||error.status===403||error.status===409)await purge();
      throw error;
    }
  }
  return {tick,purge,waitMs:()=>empty?30000:Math.min(30000,lease.remaining())};
}
async function main(){
  const settings=readSettings();
  const controller=new AbortController();
  process.once('SIGINT',()=>controller.abort());process.once('SIGTERM',()=>controller.abort());
  if(process.argv.includes('--purge')){
    await purgeDedicatedPeers(settings,execute);
    console.log('Dedicated interface peer cleanup verified');
    return;
  }
  const guard=settings.failClosed?createGuard(settings):null;
  console.log('ABYSSCORE node agent:',guard?'dedicated WireGuard lease guard':settings.provision?'dedicated WireGuard provisioning':'observe-only');
  try{
    if(guard)await guard.purge(); // never inherit unconfirmed runtime peers after restart
    while(!controller.signal.aborted){
      try{
        const result=guard?await guard.tick():await heartbeat(settings);
        console.log('Heartbeat:',result.health,'reserved:',result.reserved);
        if(!guard&&settings.provision&&['online','maintenance'].includes(result.health))await provisionCycle(settings);
      }catch{console.error('Agent cycle failed; verify node and control plane');}
      try{await sleep(Math.max(1000,guard?guard.waitMs():30000),undefined,{signal:controller.signal});}catch{break;}
    }
  }finally{
    if(guard){
      try{await guard.purge();}
      catch{console.error('Emergency peer cleanup not confirmed; isolate interface manually');process.exitCode=1;}
    }
  }
}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href)
  main().catch(()=>{console.error('Agent startup or cleanup failed; inspect dedicated interface');process.exitCode=1;});
