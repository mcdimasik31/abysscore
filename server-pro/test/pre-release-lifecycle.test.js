import {test} from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes,randomUUID} from 'node:crypto';
import {createPool} from '../src/db.js';
import {makeApp} from '../src/app.js';
import {newToken,hashToken} from '../src/security.js';

// End-to-end control-plane acceptance: real PostgreSQL, actual HTTP handlers.
// Fixture gifts and node credentials only; never charges money or configures a kernel.
test('pre-release lifecycle: all tier limits, session rotation, guest isolation and expiry',
 {skip:!process.env.DATABASE_URL,timeout:120000},async()=>{
 const pool=createPool(),app=await makeApp(pool);
 const names=[],promoIds=[],server=randomUUID(),nodeToken=newToken(),serverKey=randomBytes(32).toString('base64');
 const password='unique acceptance test password';
 const node='Node '+nodeToken,identity={interfaceName:'abyss0',publicKey:serverKey};
 let ownerIp='192.0.2.1';
 const req=(method,url,payload,authorization,remoteAddress=ownerIp)=>app.inject({method,url,...(payload?{payload}:{}),headers:authorization?{authorization}:{},remoteAddress});
 async function expect(status,method,url,payload,authorization,remoteAddress){
  const res=await req(method,url,payload,authorization,remoteAddress);
  assert.equal(res.statusCode,status,method+' '+url+' returned unexpected status '+res.statusCode);
  return status===204?null:res.json();
 }
 try{
  await pool.query("INSERT INTO vpn_servers(id,name,country_code,city,protocol,enabled,accepting_requests) VALUES($1,'Acceptance','DE','Test','WireGuard',true,true)",[server]);
  await pool.query("INSERT INTO vpn_nodes(server_id,token_hash,interface_name,server_public_key,pool_prefix,capacity,provision_enabled,endpoint_ipv4,endpoint_port,dns_ipv4) VALUES($1,$2,'abyss0',$3,'10.93.7',20,true,'192.0.2.1',51820,'10.93.7.1')",[server,hashToken(nodeToken),serverKey]);
  for(const [tier,limit] of [['standard',5],['family',10]]){
   ownerIp='192.0.2.'+limit;
   const username='accept_'+randomBytes(8).toString('hex');names.push(username);
   const reg=await expect(201,'POST','/v1/auth/register',{username,password});
   const login=await expect(200,'POST','/v1/auth/login',{username,password});
   assert.equal(login.account.id,reg.account.id);
   const refresh={refreshToken:login.refreshToken};
   const race=await Promise.all([req('POST','/v1/auth/refresh',refresh),req('POST','/v1/auth/refresh',refresh)]);
   assert.deepEqual(race.map(x=>x.statusCode).sort(),[200,401]);
   const current=race.find(x=>x.statusCode===200).json(),owner='Bearer '+current.accessToken;
   await expect(401,'GET','/v1/me',null,'Bearer '+login.accessToken);
   await expect(401,'POST','/v1/auth/refresh',refresh);
   assert.equal((await expect(200,'GET','/v1/me',null,owner)).account.id,reg.account.id);
   assert.equal((await expect(200,'GET','/v1/subscription',null,owner)).effectiveLimit,0);
   await expect(409,'POST','/v1/access/key',{currentPassword:password},owner);
   const promo=randomUUID(),secret=newToken();promoIds.push(promo);
   await pool.query("INSERT INTO vpn_promotions(id,code_hash,kind,plan_code,days,max_uses,expires_at) VALUES($1,$2,'gift',$3,30,1,now()+interval '1 day')",[promo,hashToken(secret),tier]);
   const gift={code:'ACG-'+secret};
   assert.equal((await expect(200,'POST','/v1/subscription/redeem',gift,owner)).alreadyRedeemed,false);
   assert.equal((await expect(200,'POST','/v1/subscription/redeem',gift,owner)).alreadyRedeemed,true);
   const center=await expect(200,'GET','/v1/subscription/center',null,owner);
   assert.equal(center.subscription.effectiveLimit,limit);
   assert.equal(center.events.length,1);assert.equal(center.events[0].source,'gift');
   const {accessKey}=await expect(200,'POST','/v1/access/key',{currentPassword:password},owner);
   const tokens=Array.from({length:limit+1},()=>newToken());
   const activate=(i,key=accessKey)=>req('POST','/v1/access/activate',{accessKey:key,deviceToken:tokens[i],name:'CI device '+i},owner,'198.51.100.'+(i+1));
   // Race the last seat with one extra device; exactly limit may succeed.
   const activated=await Promise.all(tokens.map((_,i)=>activate(i)));
   const admitted=activated.flatMap((res,i)=>res.statusCode===201?[{i,id:res.json().deviceId,auth:'Device '+tokens[i]}]:[]);
   assert.equal(admitted.length,limit);
   const rejected=activated.findIndex(res=>res.statusCode!==201);
   assert.equal(activated[rejected].statusCode,409);
   assert.equal(activated[rejected].json().error,'device_limit');
   const first=admitted[0],retry=await activate(first.i);
   assert.equal(retry.statusCode,200);assert.equal(retry.json().deviceId,first.id);
   const access=await expect(200,'GET','/v1/access',null,owner);
   assert.equal(access.devices.length,limit);assert.equal(access.deviceLimit,limit);
   assert.equal(access.hasKey,true);
   assert.ok(access.devices.every(x=>!('token' in x)&&!('token_hash' in x)));
   await expect(401,'GET','/v1/access',null,first.auth);
   // Rotation invalidates the shared key, not already activated device tokens.
   const rotated=await expect(200,'POST','/v1/access/key',{currentPassword:password},owner);
   assert.notEqual(rotated.accessKey,accessKey);
   assert.equal((await activate(rejected)).statusCode,401);
   await expect(200,'GET','/v1/access/device',null,first.auth);
   await expect(204,'DELETE','/v1/access/devices/'+first.id,null,owner);
   await expect(401,'GET','/v1/access/device',null,first.auth);
   const replacement=await activate(rejected,rotated.accessKey);assert.equal(replacement.statusCode,201);
   const guest='Device '+tokens[rejected];
   // Login logout must not implicitly remove a separate VPN activation.
   await expect(204,'POST','/v1/auth/logout',null,owner);
   await expect(401,'GET','/v1/me',null,owner);
   await expect(200,'GET','/v1/access/device',null,guest);
   if(tier==='family'){
    const request=await expect(201,'POST','/v1/vpn/requests',{serverId:server,publicKey:randomBytes(32).toString('base64'),deviceName:'CI'},guest);
    const url='/v1/vpn/requests/'+request.id;
    await expect(200,'POST','/v1/agent/heartbeat',{...identity,healthy:true,version:'acceptance',peerCount:0},node);
    const plan=await expect(200,'POST','/v1/agent/plan',identity,node);
    assert.equal(plan.leaseSeconds,120);
    assert.equal(plan.peers.find(x=>x.id===request.id)?.desired,'present');
    assert.equal((await expect(200,'POST','/v1/agent/ack',{...identity,results:[{id:request.id,state:'present'}]},node)).accepted,1);
    await expect(200,'GET',url+'/connection',null,guest);
    await pool.query("UPDATE vpn_subscriptions SET lifetime=true,expires_at=NULL WHERE account_id=$1",[reg.account.id]);
    const permission=await expect(200,'GET',url+'/authorization',null,guest);
    // Remaining time decreases after the agent acknowledgment; HTTP checks do not renew it.
    assert.ok(permission.remainingSeconds>0&&permission.remainingSeconds<=120);
    assert.equal((await expect(200,'GET','/v1/access/device',null,guest)).lifetime,true);
    await pool.query("UPDATE vpn_subscriptions SET lifetime=false,expires_at=now()+interval '30 days' WHERE account_id=$1",[reg.account.id]);
    // All twenty devices use one source IP. Other devices cannot borrow the request,
    // but their checks must not starve the rightful owner's check.
    for(const device of admitted.slice(1))await expect(403,'GET',url+'/authorization',null,device.auth);
    await expect(200,'GET',url+'/authorization',null,guest);
    for(let i=0;i<8;i++)await expect(200,'GET',url+'/authorization',null,guest);
    await expect(429,'GET',url+'/authorization',null,guest);
    await expect(403,'GET',url+'/authorization',null,admitted[1].auth);
    // Simulate time passing without sleeping or changing host time.
    await pool.query("UPDATE vpn_subscriptions SET expires_at=now()-interval '1 second' WHERE account_id=$1",[reg.account.id]);
    await expect(401,'GET',url+'/authorization',null,guest);
    await expect(401,'GET',url+'/connection',null,guest);
    const revoked=await expect(200,'POST','/v1/agent/plan',identity,node);
    assert.equal(revoked.peers.find(x=>x.id===request.id)?.desired,'absent');
    assert.equal((await expect(200,'POST','/v1/agent/ack',{...identity,results:[{id:request.id,state:'present'}]},node)).accepted,0);
    assert.equal((await expect(200,'POST','/v1/agent/ack',{...identity,results:[{id:request.id,state:'absent'}]},node)).accepted,1);
   }else{
    await pool.query("UPDATE vpn_subscriptions SET expires_at=now()-interval '1 second' WHERE account_id=$1",[reg.account.id]);
   }
   await expect(401,'GET','/v1/access/device',null,guest);
  }
 }finally{
  await app.close();
  try{
   await pool.query('DELETE FROM accounts WHERE username=ANY($1::text[])',[names]);
   await pool.query('DELETE FROM vpn_managed_peers WHERE server_id=$1',[server]);
   await pool.query('DELETE FROM vpn_servers WHERE id=$1',[server]);
   await pool.query('DELETE FROM vpn_promotions WHERE id=ANY($1::uuid[])',[promoIds]);
  }finally{await pool.end();}
 }
});
