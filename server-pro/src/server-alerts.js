import {readOperations} from './host-operations.js';
import {readHostMetrics} from './host-metrics.js';
export const ALERT_CATEGORIES=Object.freeze(['infrastructure','security','ssl','backup','operations']);
const optional=new Set(['abysscore-restore.timer','abysscore-restore.service','abysscore-backup-worker.timer','abysscore-backup-worker.service','abysscore-traffic.timer','abysscore-traffic.service','abysscore-update.timer','abysscore-update.service']);
const critical=new Set(['api_http','backend-api-1','backend-db-1','abysscore-https','abysscore-admin-private','ssl_file']);
const jobActions=new Set(['create_backup','refresh_metrics','restart_metrics_timer','verify_backup']);
const categoryFor=name=>name==='ssl_file'||name.startsWith('abysscore-ssl.')?'ssl':name==='backup_age'||name.startsWith('abysscore-backup')||name.startsWith('abysscore-restore.')?'backup':'infrastructure';
export function alertCandidates(ops,host,security,jobs,now=Date.now()){
 const result=[];
 const add=(key,category,severity,kind,subject,state,at)=>result.push({key,category,severity,kind,subject,state,at:new Date(at).toISOString()});
 if(ops.state==='fresh')for(const e of ops.events){
  if(e.state==='unknown'&&optional.has(e.check))continue;
  const severity=e.state==='ok'?'recovery':e.state==='failed'&&critical.has(e.check)?'critical':'warning';
  add('health:'+e.check+':'+e.at+':'+e.state,categoryFor(e.check),severity,'health',e.check,e.state,e.at*1000);
 }
 if(host.state==='fresh'&&Number.isFinite(host.lastBackupAt)&&host.lastBackupAt>0&&host.lastBackupAt*1000<=now+5000&&host.lastBackupAt*1000>=now-2592000000){
  add('backup:'+host.lastBackupAt,'backup','info','backup_created','database','succeeded',host.lastBackupAt*1000);
 }
 const failures=security.totals.filter(e=>e.category==='login'&&['unauthorized','forbidden','limited'].includes(e.outcome)).reduce((n,e)=>n+e.count,0);
 if(failures>=10)add('login:'+Math.floor(now/3600000),'security','warning','login_failures','login','warning',now);
 for(const j of jobs){
  if(!jobActions.has(j.action)||!['succeeded','failed','expired'].includes(j.status)||!j.finished_at)continue;
  add('job:'+j.id,'operations',j.status==='succeeded'?'info':'warning','job_result',j.action,j.status,new Date(j.finished_at).getTime());
 }
 return result;
}
export async function persistAlertEvents(client,events){
 if(!events.length)return;
 await client.query(`WITH input AS (
 SELECT DISTINCT ON(key) key,category,severity,kind,subject,state,at FROM jsonb_to_recordset($1::jsonb) AS x(key text,category text,severity text,kind text,subject text,state text,at timestamptz)
 WHERE at>=now()-interval '30 days' AND at<=now()+interval '5 seconds' ORDER BY key
 ), new_keys AS (
 INSERT INTO server_alert_seen(event_key,event_at) SELECT key,at FROM input ON CONFLICT DO NOTHING RETURNING event_key
 )
 INSERT INTO server_alert_events(event_key,category,severity,kind,subject,state,event_at)
 SELECT i.key,i.category,i.severity,i.kind,i.subject,i.state,i.at FROM input i JOIN new_keys n ON n.event_key=i.key ORDER BY i.at,i.key ON CONFLICT(event_key) DO NOTHING`,[JSON.stringify(events)]);
}
export async function collectAlerts(pool,securityJournal){
 const [ops,host]=await Promise.all([readOperations(),readHostMetrics()]);
 const client=await pool.connect();
 try{
  await client.query('BEGIN');
  const {rows:[lock]}=await client.query('SELECT pg_try_advisory_xact_lock(87956010) AS acquired');
  if(!lock.acquired){await client.query('ROLLBACK');return;}
  const {rows:jobs}=await client.query("SELECT id,action,status,finished_at FROM server_backup_jobs WHERE finished_at>now()-interval '30 days' ORDER BY finished_at DESC LIMIT 1000");
  const now=Date.now();
  const candidates=alertCandidates(ops,host,securityJournal.snapshot(),jobs,now);
  const state=ops.state==='fresh'&&host.state==='fresh'?'ok':'unknown';
  const {rows:[prev]}=await client.query('SELECT state FROM server_alert_monitor_state WHERE singleton FOR UPDATE');
  if(prev?.state!==state){
   await client.query("INSERT INTO server_alert_monitor_state(singleton,state) VALUES(true,$1) ON CONFLICT(singleton) DO UPDATE SET state=EXCLUDED.state,changed_at=now()",[state]);
   if(prev||state!=='ok')candidates.push({key:'monitor:'+now+':'+state,category:'infrastructure',severity:state==='ok'?'recovery':'warning',kind:'monitor',subject:'monitor',state,at:new Date(now).toISOString()});
  }
  await persistAlertEvents(client,candidates);
  await client.query("DELETE FROM server_alert_seen WHERE event_at<now()-interval '30 days'");
  await client.query("DELETE FROM server_alert_events WHERE event_at<now()-interval '30 days' OR id IN(SELECT id FROM server_alert_events ORDER BY id DESC OFFSET 2000)");
  await client.query('COMMIT');
 }catch(e){await client.query('ROLLBACK');throw e;}finally{client.release();}
}
// Production only: never overlap ticks; wait for an in-flight transaction before pool shutdown.
export function startAlertCollector(pool,journal){
 let pending=null,stopped=false;
 const tick=()=>{if(stopped||pending)return;pending=collectAlerts(pool,journal).catch(()=>console.error('ABYSSCORE alert collection failed')).finally(()=>{pending=null;});};
 const timer=setInterval(tick,60000);timer.unref();tick();
 return async()=>{stopped=true;clearInterval(timer);await pending;};
}
