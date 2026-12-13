import {test} from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes,randomUUID} from 'node:crypto';
import {createPool} from '../src/db.js';
import {makeApp} from '../src/app.js';
import {newToken,hashToken} from '../src/security.js';
import {prepareSubscription,applySubscription} from '../src/subscriptions.js';

test('single-use invites bind recipient, reject concurrent replay, preserve sponsor seats and revoke on removal',{skip:!process.env.DATABASE_URL},async()=>{
 const pool=createPool(),app=await makeApp(pool);
 const names=Array.from({length:3},(_,i)=>'invite_'+i+'_'+randomBytes(6).toString('hex'));
 const password='invitation test fixture password',users=[];let seq=0;
 const req=(method,url,payload,user)=>app.inject({method,url,...(payload?{payload}:{}),headers:user?{authorization:'Bearer '+user.accessToken}:{},remoteAddress:'192.0.2.'+(++seq)});
 const device=secret=>app.inject({url:'/v1/access/device',headers:{authorization:'Device '+secret},remoteAddress:'198.51.100.'+(++seq)});
 const url='/v1/access/invitations';
 try{
  for(const username of names){
   const reg=await req('POST','/v1/auth/register',{username,password});assert.equal(reg.statusCode,201);users.push(reg.json());
  }
  const [owner,a,b]=users,id=owner.account.id;
  const create=()=>req('POST',url,null,owner);
  assert.equal((await create()).json().error,'subscription_required');
  await pool.query("INSERT INTO vpn_subscriptions(account_id,plan_code,expires_at) VALUES($1,'standard',now()+interval '2 hours')",[id]);
  const first=(await create()).json(),second=(await create()).json();
  assert.match(second.key,/^[A-Z0-9]{24}$/);assert.notEqual(first.key,second.key);
  assert.ok(Date.parse(second.expiresAt)<=Date.now()+2*3600000);
  const redeem=(key,user,secret)=>req('POST',url+'/redeem',{key,deviceToken:secret,name:'fixture'},user);
  assert.equal((await redeem(first.key,a,newToken())).json().error,'invitation_unavailable');
  assert.equal((await redeem(second.key,owner,newToken())).json().error,'invitation_unavailable');
  assert.equal((await redeem(second.key,null,newToken())).statusCode,401);
  const tokens=[newToken(),newToken()];
  const race=await Promise.all([redeem(second.key,a,tokens[0]),redeem(second.key,b,tokens[1])]);
  assert.deepEqual(race.map(r=>r.statusCode).sort(),[201,409]);
  const index=race.findIndex(r=>r.statusCode===201),winner=[a,b][index],loser=[b,a][index],secret=tokens[index],deviceId=race[index].json().deviceId;
  assert.equal((await device(secret)).json().recipientAccountId,winner.account.id);
  const sponsor=(await req('GET','/v1/access',null,owner)).json();
  assert.equal(sponsor.devices.length,1);assert.equal(sponsor.devices[0].recipientAccountId,winner.account.id);
  const member=(await req('GET','/v1/access',null,winner)).json();
  assert.equal(member.devices.length,0);assert.equal(member.receivedDevices[0].id,deviceId);assert.equal(member.receivedDevices[0].entitled,true);
  assert.equal((await req('GET','/v1/access',null,loser)).json().receivedDevices.length,0);
  assert.equal((await req('DELETE','/v1/access/devices/'+deviceId,null,loser)).statusCode,204);
  assert.equal((await device(secret)).statusCode,200);
  assert.equal((await req('DELETE','/v1/access/devices/'+deviceId,null,winner)).statusCode,204);
  assert.equal((await device(secret)).statusCode,401);
  assert.equal((await redeem(second.key,winner,newToken())).json().error,'invitation_unavailable');
  const history=await req('GET',url,null,owner);
  assert.ok(!history.body.includes(second.key)&&!history.body.includes(hashToken('invite:v1:'+second.key)));
  assert.equal(history.json().invitations.find(x=>x.id===second.id).status,'consumed');
  assert.equal((await req('GET',url,null,winner)).json().invitations.length,0);
  const third=(await create()).json();await req('DELETE',url+'/'+third.id,null,loser);
  assert.equal((await redeem(third.key,a,newToken())).statusCode,201);
  const fourth=(await create()).json();await req('DELETE',url+'/'+fourth.id,null,owner);
  assert.equal((await redeem(fourth.key,b,newToken())).statusCode,409);
 }finally{await app.close();try{await pool.query('DELETE FROM accounts WHERE username=ANY($1::text[])',[names]);}finally{await pool.end();}}
});

test('owner activation and invite compete for last seat; expiry, recipient block and sponsor cancellation deny access',{skip:!process.env.DATABASE_URL},async()=>{
 const pool=createPool(),app=await makeApp(pool);
 const names=Array.from({length:2},(_,i)=>'seat_'+i+'_'+randomBytes(6).toString('hex'));
 const password='last seat fixture password';let seq=0;const users=[];
 const req=(method,url,payload,user)=>app.inject({method,url,...(payload?{payload}:{}),headers:user?{authorization:'Bearer '+user.accessToken}:{},remoteAddress:'192.0.2.'+(++seq)});
 const device=secret=>app.inject({url:'/v1/access/device',headers:{authorization:'Device '+secret},remoteAddress:'198.51.100.'+(++seq)});
 const url='/v1/access/invitations';
 try{
  for(const username of names){const r=await req('POST','/v1/auth/register',{username,password});assert.equal(r.statusCode,201);users.push(r.json());}
  const [owner,member]=users,id=owner.account.id;
  await pool.query("INSERT INTO vpn_subscriptions(account_id,plan_code,expires_at) VALUES($1,'standard',now()+interval '1 day')",[id]);
  const key=(await req('POST','/v1/access/key',{currentPassword:password},owner)).json().accessKey;
  const activate=secret=>req('POST','/v1/access/activate',{accessKey:key,deviceToken:secret,name:'owner device'},owner);
  const occupied=[];
  for(let i=0;i<4;i++){const r=await activate(newToken());assert.equal(r.statusCode,201);occupied.push(r.json().deviceId);}
  const invitation=(await req('POST',url,null,owner)).json();
  const memberToken=newToken(),ownerToken=newToken();
  const redeem=()=>req('POST',url+'/redeem',{key:invitation.key,deviceToken:memberToken,name:'member device'},member);
  const race=await Promise.all([activate(ownerToken),redeem()]);
  assert.deepEqual(race.map(r=>r.statusCode).sort(),[201,409]);
  if(race[0].statusCode===201){
   assert.equal(race[1].json().error,'device_limit');
   await req('DELETE','/v1/access/devices/'+race[0].json().deviceId,null,owner);
   assert.equal((await redeem()).statusCode,201);
  }
  assert.equal((await req('GET','/v1/access',null,owner)).json().devices.length,5);
  assert.equal((await req('POST',url,null,owner)).json().error,'device_limit');
  assert.equal((await device(memberToken)).statusCode,200);
  await pool.query('UPDATE accounts SET disabled=true WHERE id=$1',[member.account.id]);
  assert.equal((await device(memberToken)).statusCode,401);
  await pool.query('UPDATE accounts SET disabled=false WHERE id=$1',[member.account.id]);
  await pool.query("UPDATE vpn_subscriptions SET expires_at=now()-interval '1 second' WHERE account_id=$1",[id]);
  assert.equal((await device(memberToken)).statusCode,401);
  await pool.query("UPDATE vpn_subscriptions SET expires_at=now()+interval '1 day' WHERE account_id=$1",[id]);
  await req('DELETE','/v1/access/devices/'+occupied[0],null,owner);
  const pending=(await req('POST',url,null,owner)).json();
  const db=await pool.connect();
  try{await db.query('BEGIN');await db.query('SELECT id FROM accounts WHERE id=$1 FOR UPDATE',[id]);const change=await prepareSubscription(db,id,'cancel_subscription');await applySubscription(db,id,null,change);await db.query('COMMIT');}
  catch(e){await db.query('ROLLBACK');throw e;}finally{db.release();}
  assert.equal((await device(memberToken)).statusCode,401);
  assert.equal((await req('GET',url,null,owner)).json().invitations.find(x=>x.id===pending.id).status,'revoked');
 }finally{await app.close();try{await pool.query('DELETE FROM accounts WHERE username=ANY($1::text[])',[names]);}finally{await pool.end();}}
});

test('invited VPN peer remains scoped to its device and recipient deletion revokes the peer',{skip:!process.env.DATABASE_URL},async()=>{
 const pool=createPool(),app=await makeApp(pool);
 const names=['invitevpn_owner_'+randomBytes(5).toString('hex'),'invitevpn_user_'+randomBytes(5).toString('hex')];
 const password='invited peer fixture password',server=randomUUID(),nodeToken=newToken(),serverKey=randomBytes(32).toString('base64');
 const identity={interfaceName:'abyss0',publicKey:serverKey},node='Node '+nodeToken;
 let seq=0;const users=[];
 const req=(method,url,payload,authorization)=>app.inject({method,url,...(payload?{payload}:{}),headers:authorization?{authorization}:{},remoteAddress:'192.0.2.'+(++seq)});
 try{
  for(const username of names){
   const reg=await req('POST','/v1/auth/register',{username,password});assert.equal(reg.statusCode,201);users.push(reg.json());
  }
  const [owner,member]=users,ownerAuth='Bearer '+owner.accessToken,memberAuth='Bearer '+member.accessToken;
  await pool.query("INSERT INTO vpn_subscriptions(account_id,plan_code,expires_at) VALUES($1,'family',now()+interval '1 day')",[owner.account.id]);
  const invite=await req('POST','/v1/access/invitations',null,ownerAuth);assert.equal(invite.statusCode,201);
  const secret=newToken(),deviceAuth='Device '+secret;
  const activation=await req('POST','/v1/access/invitations/redeem',{key:invite.json().key,deviceToken:secret,name:'member device'},memberAuth);
  assert.equal(activation.statusCode,201);
  await pool.query("INSERT INTO vpn_servers(id,name,country_code,city,protocol,enabled,accepting_requests) VALUES($1,'CI','DE','Test','WireGuard',true,true)",[server]);
  await pool.query("INSERT INTO vpn_nodes(server_id,token_hash,interface_name,server_public_key,pool_prefix,capacity,provision_enabled,endpoint_ipv4,endpoint_port,dns_ipv4) VALUES($1,$2,'abyss0',$3,'10.92.5',4,true,'192.0.2.1',51820,'10.92.5.1')",[server,hashToken(nodeToken),serverKey]);
  const created=await req('POST','/v1/vpn/requests',{serverId:server,publicKey:randomBytes(32).toString('base64'),deviceName:'CI'},deviceAuth);
  assert.equal(created.statusCode,201);const id=created.json().id,url='/v1/vpn/requests/'+id;
  await req('POST','/v1/agent/heartbeat',{...identity,healthy:true,version:'test',peerCount:0},node);
  await req('POST','/v1/agent/plan',identity,node);
  assert.equal((await req('POST','/v1/agent/ack',{...identity,results:[{id,state:'present'}]},node)).json().accepted,1);
  assert.equal((await req('GET',url+'/connection',null,deviceAuth)).statusCode,200);
  assert.equal((await req('GET',url+'/connection',null,ownerAuth)).statusCode,409);
  assert.equal((await req('GET',url+'/connection',null,memberAuth)).statusCode,409);
  assert.equal((await req('GET',url+'/authorization',null,deviceAuth)).statusCode,200);
  await pool.query('DELETE FROM accounts WHERE id=$1',[member.account.id]);
  assert.equal((await req('GET',url+'/authorization',null,deviceAuth)).statusCode,401);
  assert.equal((await req('GET','/v1/access',null,ownerAuth)).json().devices.length,0);
  const peer=(await pool.query('SELECT revoked,request_id FROM vpn_managed_peers WHERE id=$1',[id])).rows[0];
  assert.deepEqual(peer,{revoked:true,request_id:null});
  const plan=await req('POST','/v1/agent/plan',identity,node);
  assert.equal(plan.json().peers.find(x=>x.id===id).desired,'absent');
 }finally{
  await app.close();
  try{await pool.query('DELETE FROM accounts WHERE username=ANY($1::text[])',[names]);await pool.query('DELETE FROM vpn_managed_peers WHERE server_id=$1',[server]);await pool.query('DELETE FROM vpn_servers WHERE id=$1',[server]);}finally{await pool.end();}
 }
});
