import {test} from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes,randomUUID,createHash} from 'node:crypto';
import {spawn,execFileSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {createPool} from '../src/db.js';
import {sealAwgProfile} from '../src/awg-profile.js';
test('agent activation requires fresh verified worker identity and only toggles its own server',{skip:!process.env.DATABASE_URL},async()=>{
 const pool=createPool(),id=randomUUID(),other=randomUUID(),token=randomBytes(32).toString('base64url'),publicKey=randomBytes(32).toString('base64');
 const profile={version:'3.1',parameters:{Jc:4,Jmin:10,Jmax:50,S1:12,S2:12,S3:12,S4:12,H1:1,H2:2,H3:3,H4:4,HeaderProtectionKey:randomBytes(32).toString('base64'),RekeyAfterTime:'100-120',RekeyTimeout:'3-7',RejectAfterTime:'150-180',KeepaliveTimeout:'5-15',MaxHandshakeAttempts:'15-20',RandomTrailers:'on',DisableCookies:'on'}};
 const sealed=sealAwgProfile(profile,id),body={serverId:id,token,publicKey,profileHash:sealed.hash};
 const source=execFileSync(process.platform==='win32'?'python':'python3',['-c',"import runpy; print(runpy.run_path('../scripts/install-managed-awg-agent.py')['ACTIVATION'])"],{encoding:'utf8'});
 const run=(mode,patch={})=>new Promise((resolve,reject)=>{
  const child=spawn(process.execPath,['--input-type=module','-e',source],{cwd:fileURLToPath(new URL('../',import.meta.url)),env:process.env,stdio:['pipe','pipe','pipe']});
  let stdout='',stderr='';child.stdout.on('data',x=>stdout+=x);child.stderr.on('data',x=>stderr+=x);
  child.on('error',reject);child.on('close',code=>resolve({code,stdout,stderr}));child.stdin.on('error',()=>{});
  child.stdin.end(JSON.stringify({...body,mode,...patch}));
 });
 try{
  for(const [server,name] of [[id,'Agent'],[other,'Unrelated']])
   await pool.query("INSERT INTO vpn_servers(id,name,country_code,city,protocol) VALUES($1,$2,'DE','Test','AmneziaWG')",[server,name]);
  await pool.query("INSERT INTO vpn_nodes(server_id,token_hash,interface_name,server_public_key,pool_prefix,capacity,endpoint_ipv4,endpoint_port,dns_ipv4,provision_enabled,awg_profile_ciphertext,awg_profile_hash) VALUES($1,$2,'abyssawg0',$3,'10.77.0',100,'89.127.210.211',41113,'1.0.0.1',true,$4,$5)",[id,createHash('sha256').update(token).digest('hex'),publicKey,sealed.ciphertext,sealed.hash]);
  assert.notEqual((await run('enable')).code,0);
  await pool.query("UPDATE vpn_nodes SET awg_confirmed_profile_hash=awg_profile_hash,last_seen_at=now(),agent_version='abysscore-awg-check/1' WHERE server_id=$1",[id]);
  await pool.query("UPDATE vpn_servers SET health='online' WHERE id=$1",[id]);
  assert.notEqual((await run('enable')).code,0);
  await pool.query("UPDATE vpn_nodes SET agent_version='abysscore-awg-agent/1' WHERE server_id=$1",[id]);
  for(const patch of [{token:'a'.repeat(43)},{publicKey:randomBytes(32).toString('base64')},{profileHash:'b'.repeat(64)},{serverId:other}])
   assert.notEqual((await run('enable',patch)).code,0);
  const result=await run('enable');assert.equal(result.code,0,result.stderr);
  assert.deepEqual(JSON.parse(result.stdout),{enabled:true,verified:true});
  assert.equal(result.stdout.includes(token),false);assert.equal(result.stdout.includes(profile.parameters.HeaderProtectionKey),false);
  assert.equal((await pool.query('SELECT enabled FROM vpn_servers WHERE id=$1',[other])).rows[0].enabled,false);
  assert.equal((await run('verify')).code,0);
  // Disabling remains possible after the worker stops heartbeating.
  await pool.query("UPDATE vpn_nodes SET last_seen_at=now()-interval '10 minutes' WHERE server_id=$1",[id]);
  const disabled=await run('disable');assert.equal(disabled.code,0,disabled.stderr);
  assert.deepEqual(JSON.parse(disabled.stdout),{enabled:false,verified:true});
  assert.notEqual((await run('verify')).code,0);
  assert.equal((await pool.query('SELECT enabled FROM vpn_servers WHERE id=$1',[other])).rows[0].enabled,false);
 }finally{await pool.query('DELETE FROM vpn_servers WHERE id=ANY($1::uuid[])',[[id,other]]);await pool.end();}
});
