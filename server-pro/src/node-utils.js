import { isIP } from 'node:net';

export function validPublicKey(value) {
  if(typeof value!=='string'||value.length!==44)return false;
  const bytes=Buffer.from(value,'base64');
  return bytes.length===32&&bytes.toString('base64')===value&&bytes.some(x=>x!==0);
}

export function validInterface(value) {
  return typeof value==='string' && /^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$/.test(value);
}

// A dedicated RFC1918 /24, .1 reserved for the node, .2-.254 for clients.
export function validPool(value) {
  if(typeof value!=='string'||!/^([0-9]{1,3}\.){2}[0-9]{1,3}$/.test(value)||isIP(value+'.0')!==4)return false;
  const [a,b]=value.split('.').map(Number);
  return a===10||(a===172&&b>=16&&b<=31)||(a===192&&b===168);
}

// Refuse non-unicast / local-only destinations. Private addresses remain valid for private nodes.
export function validNodeIPv4(value){
 if(typeof value!=='string'||isIP(value)!==4)return false;
 const [a,b]=value.split('.').map(Number);
 return a>0&&a<224&&a!==127&&!(a===169&&b===254);
}
export function freshTimestamp(value,now=Date.now()){
 if(value==null)return false;
 const age=now-new Date(value).getTime();
 return Number.isFinite(age)&&age>=-5000&&age<120000;
}
