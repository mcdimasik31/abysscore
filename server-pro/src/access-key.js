import {randomInt} from 'node:crypto';
import {hashToken} from './security.js';

const alphabet='ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
export const accessKeyPattern='^(?:[A-Z0-9]{24}|AC-[A-Za-z0-9_-]{43})$';
const modern=/^[A-Z0-9]{24}$/;
const legacy=/^AC-[A-Za-z0-9_-]{43}$/;

// 36^24 possible secrets (~124 bits), uniform without modulo bias.
export function newAccessKey(){
 return Array.from({length:24},()=>alphabet[randomInt(alphabet.length)]).join('');
}
export function parseAccessKey(value){
 if(typeof value!=='string')return null;
 if(value.length===24&&modern.test(value))return {version:2,hash:hashToken('access:v2:'+value)};
 if(value.length===46&&legacy.test(value))return {version:1,hash:hashToken(value.slice(3))};
 return null;
}

// Account row and reauthenticated session are already locked by the caller.
// The database unique constraint is the final arbiter of collisions.
export async function rotateAccessKey(db,accountId,generate=newAccessKey){
 for(let attempt=0;attempt<5;attempt++){
  const secret=generate(),parsed=parseAccessKey(secret);
  if(parsed?.version!==2)throw new Error('Invalid generated access key');
  await db.query('SAVEPOINT access_key_rotation');
  try{
   const result=await db.query(
    'INSERT INTO vpn_access_keys(account_id,key_hash,key_version) VALUES($1,$2,2) ON CONFLICT(account_id) DO UPDATE SET key_hash=EXCLUDED.key_hash,key_version=2,created_at=now() WHERE vpn_access_keys.key_hash<>EXCLUDED.key_hash RETURNING account_id',
    [accountId,parsed.hash]);
   await db.query('RELEASE SAVEPOINT access_key_rotation');
   if(result.rowCount)return secret;
  }catch(error){
   await db.query('ROLLBACK TO SAVEPOINT access_key_rotation');
   await db.query('RELEASE SAVEPOINT access_key_rotation');
   if(error.code!=='23505'||error.constraint!=='vpn_access_keys_key_hash_key')throw error;
  }
 }
 return null;
}
