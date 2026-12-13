import { validPool,validPublicKey,validInterface } from './node-utils.js';

const options={timeout:5000,maxBuffer:1024*1024,encoding:'utf8'};
function validAddress(address,pool){
  const prefix=pool+'.';
  if(typeof address!=='string'||!address.startsWith(prefix)||!address.endsWith('/32'))return false;
  const slot=Number(address.slice(prefix.length,-3));
  return Number.isInteger(slot)&&slot>=2&&slot<=254&&address===prefix+slot+'/32';
}
function parseAllowed(text){
  const map=new Map();
  for(const line of text.trim().split('\n').filter(Boolean)){
    const [key,...ips]=line.trim().split(/\s+/);
    if(!validPublicKey(key)||map.has(key))throw new Error('Invalid peer list');
    map.set(key,ips.join(' '));
  }
  return map;
}

export async function reconcile(settings,plan,run){
  if(settings.command!=='wg'||!settings.provision||!validInterface(settings.name)||
     !/^abyss[a-zA-Z0-9_-]{0,10}$/.test(settings.name)||!validPublicKey(settings.expectedKey)||
     !validPool(settings.pool)||plan.mode!=='wireguard_provision_v1'||plan.pool!==settings.pool||
     !Array.isArray(plan.peers)||plan.peers.length>253)throw new Error('Provisioning guard');
  const keys=new Map(),addresses=new Set(),ids=new Set();
  for(const p of plan.peers){
    if(!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(p.id)||
       !validPublicKey(p.publicKey)||p.publicKey===settings.expectedKey||!validAddress(p.address,settings.pool)||
       !['present','absent'].includes(p.desired)||keys.has(p.publicKey)||addresses.has(p.address)||ids.has(p.id))throw new Error('Invalid desired peers');
    keys.set(p.publicKey,p);addresses.add(p.address);ids.add(p.id);
  }
  async function read(){
    const actualKey=(await run('wg',['show',settings.name,'public-key'],options)).stdout.trim();
    if(actualKey!==settings.expectedKey)throw new Error('Interface key mismatch');
    const actual=parseAllowed((await run('wg',['show',settings.name,'allowed-ips'],options)).stdout);
    // Exclusive interface: never overwrite or remove unknown/mismatched peers.
    for(const [key,allowed] of actual){
      const entry=keys.get(key);
      if(!entry||allowed!==entry.address)throw new Error('Unmanaged peer or route');
    }
    return actual;
  }
  let actual=await read();
  const removals=plan.peers.filter(x=>x.desired==='absent'&&actual.has(x.publicKey));
  if(removals.length){
    await run('wg',['set',settings.name,...removals.flatMap(p=>['peer',p.publicKey,'remove'])],options);
    actual=await read();
    if(removals.some(p=>actual.has(p.publicKey)))throw new Error('Removal unconfirmed');
  }
  const additions=plan.peers.filter(x=>x.desired==='present'&&!actual.has(x.publicKey));
  if(additions.length){
    await run('wg',['set',settings.name,...additions.flatMap(p=>['peer',p.publicKey,'allowed-ips',p.address])],options);
    actual=await read();
  }
  if(plan.peers.some(p=>p.desired==='present'?actual.get(p.publicKey)!==p.address:actual.has(p.publicKey)))throw new Error('Peer state unconfirmed');
  return plan.peers.map(p=>({id:p.id,state:p.desired}));
}

export async function purgeDedicatedPeers(settings,run){
  if(!settings.failClosed||settings.command!=='wg'||!settings.provision||
     !/^abyss[a-zA-Z0-9_-]{0,10}$/.test(settings.name)||!validPublicKey(settings.expectedKey)||!validPool(settings.pool))throw new Error('Purge guard');
  async function read(){
    const actualKey=(await run('wg',['show',settings.name,'public-key'],options)).stdout.trim();
    if(actualKey!==settings.expectedKey)throw new Error('Interface key mismatch');
    const actual=parseAllowed((await run('wg',['show',settings.name,'allowed-ips'],options)).stdout);
    const addresses=new Set();
    if(actual.size>253)throw new Error('Unexpected peer count');
    for(const [key,address] of actual){
      if(key===settings.expectedKey||!validAddress(address,settings.pool)||addresses.has(address))throw new Error('Unexpected peer or route');
      addresses.add(address);
    }
    return actual;
  }
  // Operator explicitly declares an exclusive interface: all validated /32 peers
  // on this interface are disposable runtime state. Never modify a shared interface.
  const actual=await read();
  if(actual.size){
    await run('wg',['set',settings.name,...[...actual.keys()].flatMap(key=>['peer',key,'remove'])],options);
    if((await read()).size)throw new Error('Purge unconfirmed');
  }
  return actual.size;
}

