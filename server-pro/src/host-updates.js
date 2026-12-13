import {open} from 'node:fs/promises';
const names=['Backend Alpha','Infrastructure Smoke','Android Alpha','Android AWG Experimental','Release Candidate'];
const sha=v=>typeof v==='string'&&/^[a-f0-9]{40}$/.test(v)?v:null;
const text=(v,n)=>typeof v==='string'?v.replace(/[\u0000-\u001f\u007f]/g,' ').slice(0,n):'';
export function sanitizeUpdates(raw,running,now=Date.now()/1000){
 const installed=sha(running);
 const base={installed};
 if(!raw||raw.version!==1||!Number.isSafeInteger(raw.checkedAt)||raw.checkedAt<=0||raw.checkedAt>now+5)return {...base,state:'unavailable'};
 if(now-raw.checkedAt>3900)return {...base,state:'stale',checkedAt:raw.checkedAt};
 const head=sha(raw.head);
 if(raw.state!=='available'||!head)return {...base,state:'unavailable',checkedAt:raw.checkedAt};
 const checks=names.map(name=>{
  const r=Array.isArray(raw.checks)?raw.checks.find(c=>c?.name===name):null;
  return {name,state:['success','failed','pending','missing'].includes(r?.state)?r.state:'missing',id:Number.isSafeInteger(r?.id)&&r.id>0?r.id:null};
 });
 const matched=installed!==null&&sha(raw.base)===installed;
 const relation=installed===head?'identical':matched&&['ahead','behind','diverged'].includes(raw.comparison?.relation)?raw.comparison.relation:'unknown';
 const commits=matched&&Array.isArray(raw.comparison?.commits)?raw.comparison.commits.slice(0,20).filter(c=>sha(c?.sha)).map(c=>({sha:c.sha,title:text(c.title,160)})):[];
 const ready=relation==='ahead'&&checks.every(c=>c.state==='success');
 const release=raw.latestRelease;
 return {...base,state:'available',checkedAt:raw.checkedAt,head,relation,checks,ready,commits,latestRelease:release&&typeof release.tag==='string'?{tag:text(release.tag,80),publishedAt:text(release.publishedAt,40)}:null};
}
export async function readUpdates(path='/run/abysscore-metrics/updates.json'){
 const running=process.env.ABYSSCORE_IMAGE_REVISION;
 let h;
 try{
  h=await open(path,'r');const st=await h.stat();if(!st.isFile()||st.size>65536)return sanitizeUpdates(null,running);
  const b=Buffer.alloc(65537);const {bytesRead}=await h.read(b,0,b.length,0);
  if(bytesRead>65536)return sanitizeUpdates(null,running);
  return sanitizeUpdates(JSON.parse(b.subarray(0,bytesRead).toString('utf8')),running);
 }catch{return sanitizeUpdates(null,running);}
 finally{if(h)await h.close().catch(()=>{});}
}
