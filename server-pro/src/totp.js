import { createHmac, createCipheriv, createDecipheriv, randomBytes, timingSafeEqual } from 'node:crypto';

const alphabet='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
export function base32(buffer) {
  let bits=0,value=0,out='';
  for(const byte of buffer) {
    value=(value<<8)|byte; bits+=8;
    while(bits>=5) { bits-=5; out+=alphabet[(value>>>bits)&31]; }
  }
  if(bits) out+=alphabet[(value<<(5-bits))&31];
  return out;
}
export function generateSecret() { return randomBytes(20); }
export function hotp(secret, counter, digits=6) {
  const b=Buffer.alloc(8); b.writeBigUInt64BE(BigInt(counter));
  const h=createHmac('sha1',secret).update(b).digest();
  const offset=h[h.length-1]&15;
  return String((h.readUInt32BE(offset)&0x7fffffff)%(10**digits)).padStart(digits,'0');
}
export function matchCounter(secret, code, last=-1, now=Date.now()) {
  if(typeof code!=='string'||!/^[0-9]{6}$/.test(code)) return null;
  const step=Math.floor(now/30000);
  for(const n of [step,step-1,step+1]) {
    if(n>=0 && n>Number(last) && timingSafeEqual(Buffer.from(hotp(secret,n)),Buffer.from(code))) return n;
  }
  return null;
}
export function configuredKey() {
  const hex=process.env.MFA_ENCRYPTION_KEY||'';
  if(!/^[a-fA-F0-9]{64}$/.test(hex)) return null;
  return Buffer.from(hex,'hex');
}
export function seal(secret,key,accountId) {
  const iv=randomBytes(12), cipher=createCipheriv('aes-256-gcm',key,iv);
  cipher.setAAD(Buffer.from('abysscore-totp-v1:'+accountId));
  return Buffer.concat([iv,cipher.update(secret),cipher.final(),cipher.getAuthTag()]).toString('base64');
}
export function unseal(value,key,accountId) {
  const b=Buffer.from(value,'base64');
  if(b.length!==48) throw new Error('Invalid encrypted TOTP secret');
  const cipher=createDecipheriv('aes-256-gcm',key,b.subarray(0,12));
  cipher.setAAD(Buffer.from('abysscore-totp-v1:'+accountId));
  cipher.setAuthTag(b.subarray(b.length-16));
  return Buffer.concat([cipher.update(b.subarray(12,b.length-16)),cipher.final()]);
}
