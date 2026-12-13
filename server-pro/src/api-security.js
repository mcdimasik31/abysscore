// Process-local, bounded admission control. Existing per-IP limits remain in force.
// Count attempts, not just failures, before expensive work. No plaintext identifiers stored.
export class AttemptBudget {
 constructor({limit,windowMs,capacity=4096,clock=()=>performance.now()}){
  this.limit=limit;this.windowMs=windowMs;this.capacity=capacity;this.clock=clock;this.entries=new Map();
 }
 admit(key){
  const now=this.clock();
  let item=this.entries.get(key);
  if(item&&now>=item.until){this.entries.delete(key);item=null;}
  if(!item){
   if(this.entries.size>=this.capacity){
    for(const [k,v] of this.entries)if(now>=v.until)this.entries.delete(k);
    if(this.entries.size>=this.capacity)return {allowed:false,retryAfter:Math.ceil(this.windowMs/1000)};
   }
   item={count:0,until:now+this.windowMs};this.entries.set(key,item);
  }
  if(item.count>=this.limit)return {allowed:false,retryAfter:Math.max(1,Math.ceil((item.until-now)/1000))};
  item.count++;return {allowed:true};
 }
}
const categories=['login','register','recover','refresh','activation','device','node','admin','other'];
const outcomes=['unauthorized','forbidden','limited','invalid','conflict','unavailable'];
export function securityCategory(route){
 if(route==='/v1/auth/login')return 'login';
 if(route==='/v1/auth/register')return 'register';
 if(route==='/v1/auth/recover')return 'recover';
 if(route==='/v1/auth/refresh')return 'refresh';
 if(route==='/v1/access/activate'||route==='/v1/access/invitations/redeem')return 'activation';
 if(route?.startsWith('/v1/access/')||route?.startsWith('/v1/vpn/'))return 'device';
 if(route?.startsWith('/v1/agent/'))return 'node';
 if(route?.startsWith('/v1/admin/'))return 'admin';
 return 'other';
}
export class SecurityJournal {
 constructor(clock=()=>Date.now()){
  this.clock=clock;this.buckets=new Map();
 }
 prune(minute){
  for(const key of this.buckets.keys())if(key<minute-59||key>minute)this.buckets.delete(key);
 }
 record(route,status){
  if(typeof route!=='string'||!route.startsWith('/v1/'))return;
  const outcome=({400:'invalid',401:'unauthorized',403:'forbidden',409:'conflict',413:'invalid',429:'limited',503:'unavailable'})[status];
  if(!outcome)return;
  const minute=Math.floor(this.clock()/60000);this.prune(minute);
  let bucket=this.buckets.get(minute);
  if(!bucket){bucket=new Map();this.buckets.set(minute,bucket);}
  const key=securityCategory(route)+':'+outcome;
  bucket.set(key,Math.min(Number.MAX_SAFE_INTEGER,(bucket.get(key)||0)+1));
 }
 snapshot(){
  const minute=Math.floor(this.clock()/60000);this.prune(minute);
  const totals=new Map(),events=[];
  for(const [m,bucket] of [...this.buckets].sort((a,b)=>b[0]-a[0])){
   for(const category of categories)for(const outcome of outcomes){
    const count=bucket.get(category+':'+outcome)||0;
    if(count){
     totals.set(category+':'+outcome,(totals.get(category+':'+outcome)||0)+count);
     events.push({minute:new Date(m*60000).toISOString(),category,outcome,count});
    }
   }
  }
  return {scope:'process',windowMinutes:60,totals:[...totals].map(([key,count])=>{const [category,outcome]=key.split(':');return {category,outcome,count};}),events:events.slice(0,120),truncated:events.length>120};
 }
}
