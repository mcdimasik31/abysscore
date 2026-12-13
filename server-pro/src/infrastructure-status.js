import {readUpdates} from './host-updates.js';
import {readOperations} from './host-operations.js';
import {readHostMetrics} from './host-metrics.js';
import {databaseReady} from './runtime.js';
export async function infrastructureSnapshot(pool,proxyEnabled){
 const memory=process.memoryUsage();
 const database=await databaseReady(pool);
 let nodes=null;
 if(database){
  try{
   const {rows:[row]}=await pool.query("SELECT count(*) FILTER(WHERE s.enabled)::int AS enabled,count(*) FILTER(WHERE s.enabled AND s.health='online' AND s.health_checked_at>now()-interval '2 minutes')::int AS online,count(*) FILTER(WHERE s.enabled AND (n.last_seen_at IS NULL OR n.last_seen_at<=now()-interval '2 minutes'))::int AS stale FROM vpn_servers s LEFT JOIN vpn_nodes n ON n.server_id=s.id");
   nodes=row;
  }catch{/* no details exposed */}
 }
 return {scope:'process',uptimeSeconds:Math.floor(process.uptime()),memory:{rssBytes:memory.rss,heapUsedBytes:memory.heapUsed},
 database:{ready:database,poolTotal:pool.totalCount??null,poolIdle:pool.idleCount??null,poolWaiting:pool.waitingCount??null},
 proxy:{configured:proxyEnabled},nodes,host:await readHostMetrics(),operations:await readOperations(),updates:await readUpdates()};
}
