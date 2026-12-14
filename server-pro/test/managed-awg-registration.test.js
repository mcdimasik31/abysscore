import {test} from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes,randomUUID} from 'node:crypto';
import {readFile} from 'node:fs/promises';
import {fileURLToPath} from 'node:url';
import {spawn} from 'node:child_process';
import {createPool} from '../src/db.js';
import {awgProfileHash,openAwgProfile} from '../src/awg-profile.js';
const key=()=>randomBytes(32).toString('base64');
const profile=()=>({version:'3.1',parameters:{Jc:4,Jmin:10,Jmax:50,S1:12,S2:12,S3:12,S4:12,H1:1,H2:2,H3:3,H4:4,HeaderProtectionKey:key(),RekeyAfterTime:'100-120',RekeyTimeout:'3-7',RejectAfterTime:'150-180',KeepaliveTimeout:'5-15',MaxHandshakeAttempts:'15-20',RandomTrailers:'on',DisableCookies:'on'}});
test('operator AWG registration is disabled, encrypted, retry-safe and never overwrites a different identity',{skip:!process.env.DATABASE_URL},async()=>{
 const pool=createPool(),id=randomUUID(),other=randomUUID(),p=profile(),token=randomBytes(32).toString('base64url');
 const job=await readFile(new URL('../../scripts/register-managed-awg.mjs',import.meta.url),'utf8');
 const input={id,mode:'apply',profile:p,publicKey:key(),token};
 const run=(value,env={})=>new Promise((resolve,reject)=>{
  const child=spawn(process.execPath,['--input-type=module','-e',job],{
   cwd:fileURLToPath(new URL('../',import.meta.url)),env:{...process.env,...env},stdio:['pipe','pipe','pipe']});
  let stdout='',stderr='';child.stdout.on('data',x=>stdout+=x);child.stderr.on('data',x=>stderr+=x);
  child.on('error',reject);child.on('close',code=>resolve({code,stdout,stderr}));
  child.stdin.on('error',()=>{});child.stdin.end(JSON.stringify(value));
 });
 try{
  assert.equal((await pool.query('SELECT count(*)::int AS n FROM vpn_nodes')).rows[0].n,0,'Fixture requires an empty node catalog');
  assert.notEqual((await run({...input,mode:'verify'})).code,0);
  assert.equal((await pool.query('SELECT count(*)::int AS n FROM vpn_nodes')).rows[0].n,0);
  const responses=await Promise.all([run(input),run(input)]);
  for(const response of responses){
   assert.equal(response.code,0,response.stderr);
   assert.equal(response.stdout.includes(token),false);assert.equal(response.stderr.includes(token),false);
   assert.equal(response.stdout.includes(p.parameters.HeaderProtectionKey),false);
  }
  assert.equal(responses.map(r=>JSON.parse(r.stdout).created).filter(Boolean).length,1);
  assert.equal((await pool.query('SELECT count(*)::int AS n FROM vpn_nodes')).rows[0].n,1);
  const row=async()=>(await pool.query('SELECT n.*,s.enabled,s.accepting_requests,s.protocol FROM vpn_nodes n JOIN vpn_servers s ON s.id=n.server_id WHERE n.server_id=$1',[id])).rows[0];
  const saved=await row();
  assert.equal(saved.enabled,false);assert.equal(saved.accepting_requests,false);assert.equal(saved.provision_enabled,true);
  assert.equal(saved.protocol,'AmneziaWG');assert.equal(saved.interface_name,'abyssawg0');
  assert.equal(saved.endpoint_port,41113);assert.equal(saved.awg_confirmed_profile_hash,null);
  assert.equal(saved.awg_profile_hash,awgProfileHash(p));
  assert.deepEqual(openAwgProfile(saved.awg_profile_ciphertext,saved.awg_profile_hash,id),p);
  assert.equal(saved.awg_profile_ciphertext.includes(p.parameters.HeaderProtectionKey),false);
  assert.equal(saved.token_hash.includes(token),false);
  for(const [patch,env] of [
   [{token:randomBytes(32).toString('base64url')},{}],
   [{id:randomUUID()},{}],[{publicKey:key()},{}],
   [{profile:{...p,parameters:{...p.parameters,HeaderProtectionKey:key()}}},{}],
   [{profile:{...p,parameters:{...p.parameters,PrivateKey:'private-canary'}}},{}],
   [{enabled:true},{}],[{}, {MFA_ENCRYPTION_KEY:'b'.repeat(64)}],[{}, {MFA_ENCRYPTION_KEY:''}]
  ]){
   const result=await run({...input,...patch},env);assert.notEqual(result.code,0);
   assert.equal(result.stdout.includes(token),false);assert.equal(result.stderr.includes('private-canary'),false);
   assert.deepEqual(await row(),saved);
  }
  const verify=await run({...input,mode:'verify'});assert.equal(verify.code,0,verify.stderr);
  assert.equal(JSON.parse(verify.stdout).profileVerified,true);assert.equal(JSON.parse(verify.stdout).created,false);
  assert.deepEqual(await row(),saved);
  // A different existing node is never overwritten or adopted.
  await pool.query("INSERT INTO vpn_servers(id,name,country_code,city,protocol) VALUES($1,'Unrelated','DE','Test','WireGuard')",[other]);
  await pool.query("INSERT INTO vpn_nodes(server_id,token_hash,interface_name,server_public_key,pool_prefix,capacity) VALUES($1,$2,'wg0',$3,'10.99.0',10)",[other,'c'.repeat(64),key()]);
  assert.notEqual((await run(input)).code,0);
  assert.deepEqual(await row(),saved);
 }finally{
  await pool.query('DELETE FROM vpn_servers WHERE id=ANY($1::uuid[])',[[id,other]]);await pool.end();
 }
});
