import {randomUUID} from 'node:crypto';
import {hashToken,validPassword,verifyPassword} from './security.js';
import {readOperations} from './host-operations.js';

export function backupWorkerReady(ops){
 return ops?.state==='fresh'&&Array.isArray(ops.checks)&&ops.checks.some(c=>c.name==='abysscore-backup-worker.timer'&&c.state==='ok');
}
export const CONTROL_COOLDOWNS=Object.freeze({create_backup:3600,refresh_metrics:120,restart_metrics_timer:600,verify_backup:21600});
export function registerBackupRoutes(app,pool,{requireAdmin,passwordWork,factor,operations=readOperations}){
 const forbidden=reply=>reply.code(403).send({error:'admin_forbidden'});
 function registerQueue(path,actions){
 app.get(path,{preHandler:requireAdmin},async(req,reply)=>{
  if(req.account.role!=='superadmin'||!req.account.mfa_enabled)return forbidden(reply);
  const {rows}=await pool.query("SELECT id,actor_id,action,reason,status,created_at,started_at,finished_at FROM server_backup_jobs WHERE action=ANY($1::text[]) ORDER BY created_at DESC LIMIT 20",[actions]);
  const {rows:[activity]}=await pool.query("SELECT EXISTS(SELECT 1 FROM server_backup_jobs WHERE status IN ('pending','running')) AS active");
  return {enabled:backupWorkerReady(await operations()),active:activity.active,jobs:rows,cooldowns:CONTROL_COOLDOWNS};
 });
 app.post(path,{preHandler:requireAdmin,config:{rateLimit:{max:5,timeWindow:'1 minute'}},schema:{
  body:{type:'object',additionalProperties:false,required:['action','reason','currentPassword','otp'],properties:{
   action:{type:'string',enum:actions},reason:{type:'string',minLength:3,maxLength:240},currentPassword:{type:'string',minLength:1,maxLength:256},otp:{type:'string',pattern:'^[0-9]{6}$'}
  }}
 }},async(req,reply)=>{
  if(req.account.role!=='superadmin'||!req.account.mfa_enabled)return forbidden(reply);
  if(!backupWorkerReady(await operations()))return reply.code(503).send({error:'backup_worker_unavailable'});
  const id=req.account.id,{action,currentPassword,otp}=req.body,reason=req.body.reason.trim();
  if(reason.length<3||!validPassword(currentPassword))return reply.code(400).send({error:'invalid_request'});
  const {rows:[initial]}=await pool.query('SELECT password_hash FROM accounts WHERE id=$1 AND NOT disabled',[id]);
  if(!initial)return reply.code(401).send({error:'invalid_credentials'});
  const verified=await passwordWork(()=>verifyPassword(initial.password_hash,currentPassword));
  if(verified.saturated)return reply.code(503).send({error:'try_again'});
  if(!verified.value)return reply.code(403).send({error:'invalid_current_password'});
  const client=await pool.connect();
  try{
   await client.query('BEGIN');
   await client.query('SELECT pg_advisory_xact_lock($1)',[87956008]);
   const {rows:[actor]}=await client.query('SELECT role,disabled,password_hash,mfa_secret FROM accounts WHERE id=$1 FOR UPDATE',[id]);
   if(!actor||actor.disabled||actor.role!=='superadmin'||!actor.mfa_secret||actor.password_hash!==initial.password_hash){await client.query('ROLLBACK');return forbidden(reply);}
   const session=await client.query('SELECT id FROM sessions WHERE id=$1 AND account_id=$2 AND access_hash=$3 AND access_expires_at>now() AND refresh_expires_at>now() FOR UPDATE',[req.account.session_id,id,hashToken(req.headers.authorization.slice(7))]);
   if(!session.rowCount){await client.query('ROLLBACK');return reply.code(401).send({error:'invalid_credentials'});}
   const active=await client.query("SELECT 1 FROM server_backup_jobs WHERE status IN ('pending','running') OR (action=$1 AND created_at>now()-($2::int * interval '1 second')) LIMIT 1",[action,CONTROL_COOLDOWNS[action]]);
   if(active.rowCount){await client.query('ROLLBACK');return reply.code(409).send({error:'backup_job_busy'});}
   const failure=await factor(client,id,otp);
   if(failure){await client.query('COMMIT');return reply.code(failure.status).send({error:failure.error});}
   const jobId=randomUUID();
   await client.query('INSERT INTO server_backup_jobs(id,actor_id,session_id,reason,action) VALUES($1,$2,$3,$4,$5)',[jobId,id,req.account.session_id,reason,action]);
   await client.query('COMMIT');
   return reply.code(202).send({id:jobId,status:'pending'});
  }catch(e){await client.query('ROLLBACK');throw e;}finally{client.release();}
 });
 }
 registerQueue('/v1/admin/infrastructure/backup-jobs',['create_backup']);
 registerQueue('/v1/admin/infrastructure/control-jobs',['refresh_metrics','restart_metrics_timer','verify_backup']);
}
