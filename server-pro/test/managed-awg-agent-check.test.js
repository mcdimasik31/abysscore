import {test} from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes,randomUUID,createHash} from 'node:crypto';
import {spawn,execFileSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {createPool} from '../src/db.js';
import {sealAwgProfile} from '../src/awg-profile.js';
test('agent preflight checks encrypted profile and confirmation using a read-only database job',{skip:!process.env.DATABASE_URL},async()=>{
 const pool=createPool(),id=randomUUID(),token=randomBytes(32).toString('base64url'),publicKey=randomBytes(32).toString('base64');
 const profile={version:'3.1',parameters:{Jc:4,Jmin:10,Jmax:50,S1:12,S2:12,S3:12,S4:12,H1:1,H2:2,H3:3,H4:4,HeaderProtectionKey:randomBytes(32).toString('base64'),RekeyAfterTime:'100-120',RekeyTimeout:'3-7',RejectAfterTime:'150-180',KeepaliveTimeout:'5-15',MaxHandshakeAttempts:'15-20',RandomTrailers:'on',DisableCookies:'on'}};
 const sealed=sealAwgProfile(profile,id),input={serverId:id,token,publicKey,profileHash:sealed.hash,requireConfirmation:false};
 const python=process.platform==='win32'?'python':'python3';
 const source=execFileSync(python,['-c',"import runpy; print(runpy.run_path('../scripts/check-managed-awg-agent.py')['DATABASE_CHECK'])"],{encoding:'utf8'});
 const run=(patch={})=>new Promise((resolve,reject)=>{
  const child=spawn(process.execPath,['--input-type=module','-e',source],{cwd:fileURLToPath(new URL('../',import.meta.url)),env:process.env,stdio:['pipe','pipe','pipe']});
  let stdout='',stderr='';child.stdout.on('data',x=>stdout+=x);child.stderr.on('data',x=>stderr+=x);
  child.on('error',reject);child.on('close',code=>resolve({code,stdout,stderr}));
  child.stdin.on('error',()=>{});child.stdin.end(JSON.stringify({...input,...patch}));
 });
 const row=async()=>(await pool.query('SELECT n.*,s.enabled,s.accepting_requests,s.health FROM vpn_nodes n JOIN vpn_servers s ON s.id=n.server_id WHERE n.server_id=$1',[id])).rows[0];
 try{
  await pool.query("INSERT INTO vpn_servers(id,name,country_code,city,protocol) VALUES($1,'CI agent check','DE','Test','AmneziaWG')",[id]);
  await pool.query("INSERT INTO vpn_nodes(server_id,token_hash,interface_name,server_public_key,pool_prefix,capacity,endpoint_ipv4,endpoint_port,dns_ipv4,provision_enabled,awg_profile_ciphertext,awg_profile_hash) VALUES($1,$2,'abyssawg0',$3,'10.77.0',100,'89.127.210.211',41113,'1.0.0.1',true,$4,$5)",[id,createHash('sha256').update(token).digest('hex'),publicKey,sealed.ciphertext,sealed.hash]);
  const before=await row(),first=await run();assert.equal(first.code,0,first.stderr);
  assert.deepEqual(JSON.parse(first.stdout),{verified:true,enabled:false,empty:true,confirmed:false});
  assert.deepEqual(await row(),before);
  assert.notEqual((await run({requireConfirmation:true})).code,0);
  for(const patch of [{token:'a'.repeat(43)},{publicKey:randomBytes(32).toString('base64')},{profileHash:'b'.repeat(64)},{serverId:randomUUID()}]){
   const result=await run(patch);assert.notEqual(result.code,0);
   assert.equal(result.stdout.includes(token),false);assert.equal(result.stderr.includes(token),false);
   assert.equal(result.stdout.includes(profile.parameters.HeaderProtectionKey),false);
   assert.deepEqual(await row(),before);
  }
  await pool.query("UPDATE vpn_nodes SET awg_confirmed_profile_hash=awg_profile_hash,last_seen_at=now() WHERE server_id=$1",[id]);
  await pool.query("UPDATE vpn_servers SET health='online' WHERE id=$1",[id]);
  const confirmed=await row(),result=await run({requireConfirmation:true});assert.equal(result.code,0,result.stderr);
  assert.equal(JSON.parse(result.stdout).confirmed,true);assert.deepEqual(await row(),confirmed);
  await pool.query("UPDATE vpn_servers SET enabled=true WHERE id=$1",[id]);
  assert.notEqual((await run()).code,0);
 }finally{await pool.query('DELETE FROM vpn_servers WHERE id=$1',[id]);await pool.end();}
});
