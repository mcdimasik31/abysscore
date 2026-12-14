import {test} from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes,randomUUID} from 'node:crypto';
import {validateAwgProfile,awgProfileHash,sealAwgProfile,openAwgProfile} from '../src/awg-profile.js';
import {registrationSettings} from '../src/node-registration.js';
import {connectionParameters} from '../src/connection-parameters.js';
import {catalogEntry} from '../src/server-catalog.js';

const key=()=>randomBytes(32).toString('base64');
const profile=()=>({version:'3.1',parameters:{Jc:4,Jmin:10,Jmax:50,S1:12,S2:12,S3:12,S4:12,H1:1,H2:2,H3:3,H4:4,HeaderProtectionKey:key(),RekeyAfterTime:'100-120',RekeyTimeout:'3-7',RejectAfterTime:'150-180',KeepaliveTimeout:'5-15',MaxHandshakeAttempts:'15-20',RandomTrailers:'on',DisableCookies:'on'}});
test('AWG v3.1 validates every field and rejects secret/private or unknown input',()=>{
 const p=profile();assert.deepEqual(validateAwgProfile(p),p);
 const reversed={version:'3.1',parameters:Object.fromEntries(Object.entries(p.parameters).reverse())};
 assert.equal(awgProfileHash(p),awgProfileHash(reversed));
 for(const patch of [{Jc:65},{Jmin:51},{Jmax:1281},{S3:11},{S4:1025},{H1:2},{H4:2**32},{HeaderProtectionKey:Buffer.alloc(32).toString('base64')},{RekeyTimeout:'01-2'},{RekeyAfterTime:'120-100'},{RejectAfterTime:'120-180'},{KeepaliveTimeout:'0-5'},{RandomTrailers:true},{DisableCookies:'yes'},{PrivateKey:key()},{PresharedKey:key()},{Unknown:'no'}]){
  assert.throws(()=>validateAwgProfile({...p,parameters:{...p.parameters,...patch}}),/^Error: Invalid AWG profile$/);
 }
 const missing=structuredClone(p);delete missing.parameters.S4;
 for(const invalid of [missing,null,[],{...p,privateKey:key()},{...p,version:'2.0'},Object.assign(Object.create({bad:true}),p)])
  assert.throws(()=>validateAwgProfile(invalid));
});
test('AWG encryption is randomized and bound to node ID, hash, and key',()=>{
 const p=profile(),id=randomUUID(),master=randomBytes(32),sealed=sealAwgProfile(p,id,master);
 assert.deepEqual(openAwgProfile(sealed.ciphertext,sealed.hash,id,master),p);
 assert.equal(sealed.ciphertext.includes(p.parameters.HeaderProtectionKey),false);
 assert.notEqual(sealAwgProfile(p,id,master).ciphertext,sealed.ciphertext);
 for(const [cipher,hash,node,k] of [
  [sealed.ciphertext,sealed.hash,randomUUID(),master],
  [sealed.ciphertext,sealed.hash,id,randomBytes(32)],
  [sealed.ciphertext,'f'.repeat(64),id,master],
  [sealed.ciphertext.slice(0,-6)+'AAAAAA',sealed.hash,id,master],
  [sealed.ciphertext+'\n',sealed.hash,id,master],
  [sealed.ciphertext,sealed.hash,id,null],
  ['invalid',sealed.hash,id,master]
 ])assert.equal(openAwgProfile(cipher,hash,node,k),null);
 assert.throws(()=>sealAwgProfile(p,id,null),/^Error: Invalid AWG profile$/);
});
test('AWG registration requires complete validated profile and starts disabled',()=>{
 const env={NODE_NAME:'AWG test',NODE_CITY:'Test',NODE_COUNTRY:'DE',NODE_PROTOCOL:'AmneziaWG',NODE_INTERFACE:'abyssawg0',NODE_PUBLIC_KEY:key(),NODE_POOL:'10.77.0',NODE_ENDPOINT_IPV4:'192.0.2.1',NODE_ENDPOINT_PORT:'41113',NODE_DNS_IPV4:'1.0.0.1',NODE_PROVISION:'true',NODE_AWG_PROFILE_JSON:JSON.stringify(profile())};
 const s=registrationSettings(env);assert.equal(s.enabled,false);assert.equal(s.awgProfile.version,'3.1');
 for(const patch of [{NODE_ENABLE:'true'},{NODE_AWG_PROFILE_JSON:undefined},{NODE_AWG_PROFILE_JSON:'{}'},{NODE_AWG_PROFILE_JSON:'not json'},{NODE_INTERFACE:'awg0'},{NODE_DNS_IPV4:''},{NODE_PROTOCOL:'WireGuard'},{NODE_PROVISION:'false'}])
  assert.throws(()=>registrationSettings({...env,...patch}));
});
test('AWG connection decrypts only fresh attested profile; catalog contains no header secret',()=>{
 const old=process.env.MFA_ENCRYPTION_KEY;process.env.MFA_ENCRYPTION_KEY=randomBytes(32).toString('hex');
 try{
  const p=profile(),server=randomUUID(),sealed=sealAwgProfile(p,server);
  const row={id:randomUUID(),server_id:server,public_key:key(),server_public_key:key(),protocol:'AmneziaWG',
   enabled:true,provision_enabled:true,revoked:false,health:'online',confirmed_state:'present',
   confirmed_at:new Date(),health_checked_at:new Date(),pool_prefix:'10.77.0',slot:2,
   endpoint_ipv4:'192.0.2.1',endpoint_port:41113,dns_ipv4:'1.0.0.1',
   capacity:10,occupied:1,pending:0,accepting_requests:true,
   awg_profile_ciphertext:sealed.ciphertext,awg_profile_hash:sealed.hash,awg_confirmed_profile_hash:sealed.hash};
  const result=connectionParameters(row);assert.deepEqual(result.awgProfile,p);
  assert.equal(result.protocol,'AmneziaWG');assert.equal(result.address,'10.77.0.2/32');
  assert.equal(result.awg_profile_ciphertext,undefined);
  assert.equal(catalogEntry(row).smartReady,true);
  for(const name of ['awg_profile_ciphertext','awg_profile_hash','awg_confirmed_profile_hash','awgProfile'])
   assert.equal(Object.hasOwn(catalogEntry(row),name),false);
  assert.equal(JSON.stringify(catalogEntry(row)).includes(p.parameters.HeaderProtectionKey),false);
  for(const patch of [{awg_profile_ciphertext:null},{awg_confirmed_profile_hash:null},{awg_profile_hash:'a'.repeat(64)},{awg_profile_ciphertext:'v1:garbled'},{server_id:randomUUID()},{revoked:true},{confirmed_at:new Date(Date.now()-120001)}])
   assert.equal(connectionParameters({...row,...patch}),null);
  delete process.env.MFA_ENCRYPTION_KEY;assert.equal(connectionParameters(row),null);
 }finally{if(old===undefined)delete process.env.MFA_ENCRYPTION_KEY;else process.env.MFA_ENCRYPTION_KEY=old;}
});
