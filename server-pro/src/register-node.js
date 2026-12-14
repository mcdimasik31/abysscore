import { randomUUID } from 'node:crypto';
import { createPool } from './db.js';
import { newToken,hashToken } from './security.js';
import {sealAwgProfile} from './awg-profile.js';
import {registrationSettings} from './node-registration.js';

// Operator-only CLI. Creates a new node; never overwrites an existing server.
const {name,city,country,protocol,iface,publicKey,prefix,capacity,enabled,endpoint,dns,port,provision,awgProfile}=registrationSettings();
const pool=createPool(),client=await pool.connect();
const id=randomUUID(),token=newToken();
const profile=awgProfile?sealAwgProfile(awgProfile,id):null;
try{
 await client.query('BEGIN');
 await client.query('INSERT INTO vpn_servers(id,name,country_code,city,protocol,enabled,accepting_requests) VALUES($1,$2,$3,$4,$5,$6,$6)',[id,name,country,city,protocol,enabled]);
 await client.query('INSERT INTO vpn_nodes(server_id,token_hash,interface_name,server_public_key,pool_prefix,capacity,endpoint_ipv4,endpoint_port,dns_ipv4,provision_enabled,awg_profile_ciphertext,awg_profile_hash) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)',[id,hashToken(token),iface,publicKey,prefix,capacity,endpoint,port,dns,provision,profile?.ciphertext??null,profile?.hash??null]);
 await client.query('COMMIT');
 // This is the only plaintext copy printed by the registration CLI. Store it privately.
 console.log(JSON.stringify({serverId:id, nodeToken:token,enabled,provisionEnabled:provision},null,2));
}catch(e){await client.query('ROLLBACK');throw e;}finally{client.release();await pool.end();}
