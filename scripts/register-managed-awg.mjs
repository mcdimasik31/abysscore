// Operator-only registration job. Input and node credentials travel through stdin, never argv.
// Run with cwd=/app inside the API container, or cwd=server-pro for isolated CI fixtures.
import {pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';
const base=pathToFileURL(process.cwd()+'/');
let pool,client;
try {
 let input=Buffer.alloc(0);
 for await(const part of process.stdin){input=Buffer.concat([input,part]);if(input.length>8192)throw Error();}
 const value=JSON.parse(input.toString('utf8'));
 if(!value||typeof value!=='object'||Array.isArray(value)||Object.keys(value).sort().join(',')!=='id,mode,profile,publicKey,token'||
   !['apply','verify'].includes(value.mode)||!(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/).test(value.id)||
   typeof value.token!=='string'||!(/^[A-Za-z0-9_-]{43}$/).test(value.token)||
   Buffer.from(value.token,'base64url').toString('base64url')!==value.token)throw Error();
 const {registrationSettings}=await import(new URL('src/node-registration.js',base));
 const {sealAwgProfile,openAwgProfile,awgProfileHash}=await import(new URL('src/awg-profile.js',base));
 const {createPool}=await import(new URL('src/db.js',base));
 const env={NODE_NAME:'ABYSSCORE — Германия',NODE_CITY:'Не указан',NODE_COUNTRY:'DE',
  NODE_PROTOCOL:'AmneziaWG',NODE_INTERFACE:'abyssawg0',NODE_PUBLIC_KEY:value.publicKey,
  NODE_POOL:'10.77.0',NODE_CAPACITY:'100',NODE_ENABLE:'false',NODE_PROVISION:'true',
  NODE_ENDPOINT_IPV4:'89.127.210.211',NODE_ENDPOINT_PORT:'41113',NODE_DNS_IPV4:'1.0.0.1',
  NODE_AWG_PROFILE_JSON:JSON.stringify(value.profile)};
 const settings=registrationSettings(env),sealed=sealAwgProfile(settings.awgProfile,value.id);
 const tokenHash=createHash('sha256').update(value.token).digest('hex');
 const matches=row=>row&&row.name===settings.name&&row.city===settings.city&&row.country_code==='DE'&&
  row.protocol==='AmneziaWG'&&row.enabled===false&&row.accepting_requests===false&&row.health==='unknown'&&
  row.interface_name===settings.iface&&row.server_public_key===settings.publicKey&&row.pool_prefix===settings.prefix&&
  row.capacity===100&&row.endpoint_ipv4===settings.endpoint&&row.endpoint_port===settings.port&&row.dns_ipv4===settings.dns&&
  row.provision_enabled===true&&row.token_hash===tokenHash&&row.awg_profile_hash===sealed.hash&&
  row.awg_confirmed_profile_hash===null&&row.last_seen_at===null&&row.local_peer_count===null&&
  row.agent_version===null&&row.token_rotated_at===null&&
  awgProfileHash(openAwgProfile(row.awg_profile_ciphertext,row.awg_profile_hash,value.id))===sealed.hash;
 pool=createPool();client=await pool.connect();
 await client.query(value.mode==='verify'?'BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY':'BEGIN');
 await client.query("SET LOCAL statement_timeout='5s'");
 await client.query("SET LOCAL lock_timeout='5s'");
 if(value.mode==='apply'){
  await client.query('SELECT pg_advisory_xact_lock(87956004)');
  await client.query('LOCK TABLE vpn_servers,vpn_nodes IN SHARE ROW EXCLUSIVE MODE');
 }
 const {rows:[count]}=await client.query('SELECT count(*)::int AS n FROM vpn_nodes');
 const select='SELECT n.*,s.name,s.city,s.country_code,s.protocol,s.enabled,s.accepting_requests,s.health FROM vpn_servers s JOIN vpn_nodes n ON n.server_id=s.id WHERE s.id=$1';
 let {rows:[row]}=await client.query(select,[value.id]),created=false;
 if(row){
  if(count.n!==1||!matches(row))throw Error();
 }else{
  if(value.mode!=='apply'||count.n!==0)throw Error();
  await client.query('INSERT INTO vpn_servers(id,name,country_code,city,protocol,enabled,accepting_requests) VALUES($1,$2,$3,$4,$5,false,false)',
   [value.id,settings.name,settings.country,settings.city,settings.protocol]);
  await client.query('INSERT INTO vpn_nodes(server_id,token_hash,interface_name,server_public_key,pool_prefix,capacity,endpoint_ipv4,endpoint_port,dns_ipv4,provision_enabled,awg_profile_ciphertext,awg_profile_hash) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,true,$10,$11)',
   [value.id,tokenHash,settings.iface,settings.publicKey,settings.prefix,settings.capacity,settings.endpoint,settings.port,settings.dns,sealed.ciphertext,sealed.hash]);
  ({rows:[row]}=await client.query(select,[value.id]));
  if(!matches(row))throw Error();
  created=true;
 }
 await client.query('COMMIT');
 console.log(JSON.stringify({serverId:value.id,created,enabled:false,provisionEnabled:true,
  profileEncrypted:true,profileVerified:true,credentialMatches:true,profileHash:sealed.hash}));
}catch{
 if(client)try{await client.query('ROLLBACK');}catch{}
 console.error(JSON.stringify({error:'managed_awg_registration_failed'}));process.exitCode=1;
}finally{client?.release();if(pool)await pool.end();}
