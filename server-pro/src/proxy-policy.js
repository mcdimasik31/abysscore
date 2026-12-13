import {isIP} from 'node:net';
import {timingSafeEqual} from 'node:crypto';

// Keep Fastify trustProxy disabled. Only the rate-limit key uses this narrow channel.
// A local Docker gateway address can be shared by other host processes, so also
// require a dedicated secret. Caddy overwrites both custom headers on every request.
export function canonicalIp(value){
 if(typeof value!=='string'||value.includes('%')||!isIP(value))return null;
 if(isIP(value)===4)return value;
 const ip=new URL('http://['+value+']/').hostname.slice(1,-1);
 const mapped=/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(ip);
 if(mapped){
  const a=parseInt(mapped[1],16),b=parseInt(mapped[2],16);
  return [a>>8,a&255,b>>8,b&255].join('.');
 }
 return ip;
}
function privatePeer(ip){
 if(!ip||isIP(ip)!==4)return false;
 const [a,b]=ip.split('.').map(Number);
 return a===127||a===10||(a===172&&b>=16&&b<=31)||(a===192&&b===168);
}
export function proxyPolicy(env=process.env){
 const raw=env.ABYSSCORE_PROXY_PEER||'',secret=env.ABYSSCORE_PROXY_SECRET||'';
 if(!raw&&!secret)return {enabled:false,key:request=>canonicalIp(request.ip)||'unknown'};
 const peer=canonicalIp(raw);
 if(!privatePeer(peer)||!/^[a-fA-F0-9]{64}$/.test(secret))throw new Error('Invalid trusted proxy configuration');
 const expected=Buffer.from(secret,'ascii');
 return {enabled:true,key(request){
  const direct=canonicalIp(request.ip)||'unknown';
  const proof=request.headers['x-abysscore-proxy-proof'];
  if(direct!==peer||typeof proof!=='string'||!/^[a-fA-F0-9]{64}$/.test(proof)||!timingSafeEqual(expected,Buffer.from(proof,'ascii')))return direct;
  return canonicalIp(request.headers['x-abysscore-client-ip'])||direct;
 }};
}
