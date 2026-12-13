import {open} from 'node:fs/promises';
const names=new Set(['api_http','abysscore-metrics.timer','abysscore-backup.timer','abysscore-ssl.timer','abysscore-admin-network.timer','abysscore-backup.service','abysscore-ssl.service','abysscore-admin-network.service','backend-api-1','backend-db-1','abysscore-https','abysscore-admin-private','amnezia-awg2','amnezia-wireguard','amnezia-openvpn','amnezia-ipsec','amnezia-mtproxy','WireGuard_stats','AmneziaWG_stats','ssl_file','backup_age','cpu','ram','disk','abysscore-restore.timer','abysscore-restore.service','abysscore-backup-worker.timer','abysscore-backup-worker.service','abysscore-traffic.timer','abysscore-traffic.service','abysscore-update.timer','abysscore-update.service']);
const states=new Set(['ok','warning','failed','unknown']);
const sha=v=>typeof v==='string'&&/^[a-f0-9]{40}$/.test(v)?v:null;
export function sanitizeOperations(raw,now=Date.now()/1000){
 if(!raw||raw.version!==1||!Number.isSafeInteger(raw.sampledAt)||raw.sampledAt<=0||raw.sampledAt>now+5||now-raw.sampledAt>120)return {state:'stale'};
 const checks=[...names].filter(key=>Object.hasOwn(raw.checks||{},key)).map(key=>({name:key,state:states.has(raw.checks[key])?raw.checks[key]:'unknown'}));
 const events=Array.isArray(raw.events)?raw.events.slice(0,200).filter(e=>e&&names.has(e.check)&&states.has(e.state)&&Number.isSafeInteger(e.at)&&e.at>=now-2592000&&e.at<=now+5).map(e=>({at:e.at,check:e.check,state:e.state})):[];
 return {state:'fresh',sampledAt:raw.sampledAt,checks,events,revision:{checkout:sha(raw.revision?.checkout),cachedOriginMain:sha(raw.revision?.cachedOriginMain)}};
}
export async function readOperations(path='/run/abysscore-metrics/operations.json'){
 let handle;
 try{
  handle=await open(path,'r');
  const st=await handle.stat();
  if(!st.isFile()||st.size>65536)return {state:'unavailable'};
  const buf=Buffer.alloc(65537);const {bytesRead}=await handle.read(buf,0,buf.length,0);
  if(bytesRead>65536)return {state:'unavailable'};
  return sanitizeOperations(JSON.parse(buf.subarray(0,bytesRead).toString('utf8')));
 }catch{return {state:'unavailable'};}
 finally{if(handle)await handle.close().catch(()=>{});}
}
