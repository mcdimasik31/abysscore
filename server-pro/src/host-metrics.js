import {open} from 'node:fs/promises';
const count=v=>Number.isSafeInteger(v)&&v>=0?v:null;
const percent=v=>typeof v==='number'&&Number.isFinite(v)&&v>=0&&v<=100?v:null;
const stamp=v=>Number.isFinite(v)&&v>0&&v<4102444800?v:null;
const allowedNames=new Set(['backend-api-1','backend-db-1','abysscore-https','abysscore-admin-private','amnezia-awg2','amnezia-wireguard','amnezia-openvpn','amnezia-ipsec','amnezia-mtproxy']);
const statuses=new Set(['created','running','paused','restarting','removing','exited','dead','unavailable','unknown']);
const healths=new Set(['healthy','unhealthy','starting','none','unknown']);
export function sanitizePeers(raw,now){
 const rows=[],seen=new Set();
 if(!Array.isArray(raw))return rows;
 for(const p of raw.slice(0,50)){
  if(!p||typeof p.id!=='string'||!/^[a-f0-9]{24}$/.test(p.id)||seen.has(p.id))continue;
  const rx=count(p.rxBytes),tx=count(p.txBytes);
  if(rx===null||tx===null)continue;
  seen.add(p.id);
  rows.push({id:p.id,rxBytes:rx,txBytes:tx,lastHandshakeAt:stamp(p.lastHandshakeAt)&&p.lastHandshakeAt<=now+5?p.lastHandshakeAt:null});
 }
 return rows;
}
export function sanitizeHost(raw,now=Date.now()/1000){
 if(!raw||raw.version!==1||!stamp(raw.sampledAt)||raw.sampledAt>now+5||now-raw.sampledAt>120)return {state:'stale'};
 const host={state:'fresh',sampledAt:raw.sampledAt,cpuPercent:percent(raw.cpuPercent),uptimeSeconds:count(raw.uptimeSeconds),
 memory:{totalBytes:count(raw.memory?.totalBytes),availableBytes:count(raw.memory?.availableBytes)},
 disk:{totalBytes:count(raw.disk?.totalBytes),usedBytes:count(raw.disk?.usedBytes)},
 network:null,containers:[],certificateExpiresAt:stamp(raw.certificateExpiresAt),lastBackupAt:stamp(raw.lastBackupAt),alerts:[]};
 if(raw.network&&typeof raw.network.interface==='string'&&/^[a-zA-Z0-9_.-]{1,15}$/.test(raw.network.interface)){
  host.network={interface:raw.network.interface,rxBytes:count(raw.network.rxBytes),txBytes:count(raw.network.txBytes),
   rxBytesPerSecond:count(raw.network.rxBytesPerSecond),txBytesPerSecond:count(raw.network.txBytesPerSecond)};
 }
 if(Array.isArray(raw.containers))for(const c of raw.containers.slice(0,20)){
  if(!c||!allowedNames.has(c.name)||host.containers.some(x=>x.name===c.name))continue;
  host.containers.push({name:c.name,status:statuses.has(c.status)?c.status:'unknown',health:healths.has(c.health)?c.health:'unknown',restarts:count(c.restarts)});
 }
 host.vpn=[];
 if(Array.isArray(raw.vpn))for(const item of raw.vpn.slice(0,4)){
  if(!item||!['AmneziaWG','WireGuard'].includes(item.name)||host.vpn.some(v=>v.name===item.name))continue;
  const peers=count(item.peers),recent=count(item.recent);
  host.vpn.push(item.state==='available'&&peers!==null&&recent!==null&&recent<=peers?
   {name:item.name,state:'available',peers,recent,lastHandshakeAt:stamp(item.lastHandshakeAt),rxBytes:count(item.rxBytes),txBytes:count(item.txBytes),clients:sanitizePeers(item.clients,now)}:
   {name:item.name,state:'unavailable'});
 }
 const b=raw.backups;
 host.backups=b?.state==='available'?{state:'available',count:count(b.count),totalBytes:count(b.totalBytes),
 recent:Array.isArray(b.recent)?b.recent.slice(0,30).filter(x=>x&&stamp(x.createdAt)&&x.createdAt<=now+5&&count(x.bytes)!==null).map(x=>({createdAt:x.createdAt,bytes:x.bytes,restoreVerifiedAt:stamp(x.restoreVerifiedAt)&&x.restoreVerifiedAt<=now+5?x.restoreVerifiedAt:null})):[]}:{state:'unavailable'};
 const {memory:m,disk:d}=host;
 if(host.cpuPercent!==null&&host.cpuPercent>=90)host.alerts.push('cpu_high');
 if(m.totalBytes>0&&m.availableBytes!==null&&m.availableBytes/m.totalBytes<=0.1)host.alerts.push('memory_low');
 if(d.totalBytes>0&&d.usedBytes!==null&&d.usedBytes/d.totalBytes>=0.85)host.alerts.push('disk_high');
 if(host.certificateExpiresAt===null)host.alerts.push('certificate_unknown');
 if(host.certificateExpiresAt!==null&&host.certificateExpiresAt-now<=86400)host.alerts.push('certificate_expiring');
 if(host.lastBackupAt===null||now-host.lastBackupAt>93600||host.lastBackupAt>now+5)host.alerts.push('backup_missing_or_old');
 if(host.containers.some(c=>['backend-api-1','backend-db-1','abysscore-https','abysscore-admin-private'].includes(c.name)&&(c.status!=='running'||c.health==='unhealthy')))host.alerts.push('core_container_unavailable');
 return host;
}
export async function readHostMetrics(path='/run/abysscore-metrics/host.json'){
 let handle;
 try{
  handle=await open(path,'r');
  const st=await handle.stat();
  if(!st.isFile()||st.size>32768)return {state:'unavailable'};
  const buf=Buffer.alloc(32769);const {bytesRead}=await handle.read(buf,0,buf.length,0);
  if(bytesRead>32768)return {state:'unavailable'};
  return sanitizeHost(JSON.parse(buf.subarray(0,bytesRead).toString('utf8')));
 }catch{return {state:'unavailable'};}
 finally{if(handle)await handle.close().catch(()=>{});}
}

const ranges={'24h':[86400,300],'7d':[604800,1800],'30d':[2592000,7200]};
export function sanitizeHistory(raw,range,now=Date.now()/1000){
 const limits=Object.hasOwn(ranges,range)?ranges[range]:null;
 if(!limits)return {state:'unavailable',points:[]};
 const [window,step]=limits;
 if(!raw||raw.version!==1||!stamp(raw.sampledAt)||raw.sampledAt>now+5||!Array.isArray(raw.ranges?.[range]))return {state:'unavailable',points:[]};
 const seen=new Set(),points=[];
 for(const p of raw.ranges[range].slice(0,400)){
  if(!p||!Number.isSafeInteger(p.t)||p.t%step!==0||p.t<now-window-step||p.t>now||seen.has(p.t))continue;
  seen.add(p.t);
  const speed=v=>Number.isFinite(v)&&v>=0&&v<=Number.MAX_SAFE_INTEGER?v:null;
  points.push({t:p.t,cpu:percent(p.cpu),ram:percent(p.ram),disk:percent(p.disk),rx:speed(p.rx),tx:speed(p.tx)});
 }
 points.sort((a,b)=>a.t-b.t);
 return {state:now-raw.sampledAt>900?'stale':'fresh',sampledAt:raw.sampledAt,step,window,points};
}
export async function readHostHistory(range,path='/run/abysscore-metrics/history.json'){
 let handle;
 try{
  handle=await open(path,'r');
  const st=await handle.stat();
  if(!st.isFile()||st.size>262144)return {state:'unavailable',points:[]};
  const buf=Buffer.alloc(262145);const {bytesRead}=await handle.read(buf,0,buf.length,0);
  if(bytesRead>262144)return {state:'unavailable',points:[]};
  return sanitizeHistory(JSON.parse(buf.subarray(0,bytesRead).toString('utf8')),range);
 }catch{return {state:'unavailable',points:[]};}
 finally{if(handle)await handle.close().catch(()=>{});}
}
