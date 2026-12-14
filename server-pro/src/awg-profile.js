import {createHash,createCipheriv,createDecipheriv,randomBytes} from 'node:crypto';
import {validPublicKey} from './node-utils.js';
import {configuredKey} from './totp.js';

const fields=['Jc','Jmin','Jmax','S1','S2','S3','S4','H1','H2','H3','H4','HeaderProtectionKey','RekeyAfterTime','RekeyTimeout','RejectAfterTime','KeepaliveTimeout','MaxHandshakeAttempts','RandomTrailers','DisableCookies'];
const uuid=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const bad=()=>{throw new Error('Invalid AWG profile');};
function object(value){return value&&typeof value==='object'&&!Array.isArray(value)&&Object.getPrototypeOf(value)===Object.prototype;}
function integer(value,min,max){if(!Number.isInteger(value)||value<min||value>max)bad();return value;}
function range(value,min,max){
 if(typeof value!=='string'||!/^\d{1,5}(?:-\d{1,5})?$/.test(value))bad();
 const parts=value.split('-').map(Number),a=parts[0],b=parts[1]??a;
 integer(a,min,max);integer(b,a,max);
 if(String(a)!==value.split('-')[0]||(parts.length===2&&String(b)!==value.split('-')[1]))bad();
 return [a,b];
}
// Deliberately supports only the dedicated node's v3.1 dialect; unknown fields fail closed.
export function validateAwgProfile(value){
 if(!object(value)||Object.keys(value).length!==2||value.version!=='3.1'||!object(value.parameters))bad();
 const p=value.parameters;
 if(Object.keys(p).length!==fields.length||fields.some(k=>!Object.hasOwn(p,k)))bad();
 integer(p.Jc,0,64);integer(p.Jmin,0,1280);integer(p.Jmax,p.Jmin,1280);
 for(const k of ['S1','S2','S3','S4'])integer(p[k],12,1024);
 for(const k of ['H1','H2','H3','H4'])integer(p[k],0,0xffffffff);
 if(new Set([p.H1,p.H2,p.H3,p.H4]).size!==4||!validPublicKey(p.HeaderProtectionKey))bad();
 const after=range(p.RekeyAfterTime,1,3600),reject=range(p.RejectAfterTime,1,7200);
 if(reject[0]<=after[1])bad();
 range(p.RekeyTimeout,1,60);range(p.KeepaliveTimeout,1,120);range(p.MaxHandshakeAttempts,1,100);
 for(const k of ['RandomTrailers','DisableCookies'])if(!['on','off'].includes(p[k]))bad();
 return {version:'3.1',parameters:Object.fromEntries(fields.map(k=>[k,p[k]]))};
}
export function awgProfileHash(profile){
 return createHash('sha256').update(JSON.stringify(validateAwgProfile(profile))).digest('hex');
}
function encryptionContext(key,serverId){
 if(!Buffer.isBuffer(key)||key.length!==32||!uuid.test(serverId))bad();
 return Buffer.from('abysscore-awg-profile-v1:'+serverId);
}
export function sealAwgProfile(profile,serverId,key=configuredKey()){
 const aad=encryptionContext(key,serverId),iv=randomBytes(12);
 const canonical=validateAwgProfile(profile),cipher=createCipheriv('aes-256-gcm',key,iv);
 cipher.setAAD(aad);
 const encrypted=Buffer.concat([iv,cipher.update(JSON.stringify(canonical),'utf8'),cipher.final(),cipher.getAuthTag()]);
 return {ciphertext:'v1:'+encrypted.toString('base64'),hash:awgProfileHash(canonical)};
}
export function openAwgProfile(ciphertext,hash,serverId,key=configuredKey()){
 try{
  const aad=encryptionContext(key,serverId);
  if(typeof ciphertext!=='string'||ciphertext.length>4096||!ciphertext.startsWith('v1:')||!validProfileHash(hash))bad();
  const encoded=ciphertext.slice(3),bytes=Buffer.from(encoded,'base64');
  if(bytes.length<30||bytes.toString('base64')!==encoded)bad();
  const cipher=createDecipheriv('aes-256-gcm',key,bytes.subarray(0,12));
  cipher.setAAD(aad);cipher.setAuthTag(bytes.subarray(-16));
  const profile=validateAwgProfile(JSON.parse(Buffer.concat([cipher.update(bytes.subarray(12,-16)),cipher.final()]).toString('utf8')));
  if(awgProfileHash(profile)!==hash)bad();
  return profile;
 }catch{return null;}
}
export function validProfileHash(value){return typeof value==='string'&&/^[0-9a-f]{64}$/.test(value);}
export function configuredAwgProfile(row){
 return row?.protocol==='AmneziaWG'&&typeof row.awg_profile_ciphertext==='string'&&
  row.awg_profile_ciphertext.length>=43&&row.awg_profile_ciphertext.length<=4096&&row.awg_profile_ciphertext.startsWith('v1:')&&validProfileHash(row.awg_profile_hash);
}
export function confirmedAwgProfile(row){
 return configuredAwgProfile(row)&&row.awg_confirmed_profile_hash===row.awg_profile_hash;
}
