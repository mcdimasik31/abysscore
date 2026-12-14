import {validateAwgProfile} from './awg-profile.js';
import {validInterface,validPublicKey,validPool,validNodeIPv4} from './node-utils.js';

// Registration creates database records only. Provisioning is explicit and starts disabled.
export function registrationSettings(env=process.env){
 const name=env.NODE_NAME?.trim(),city=env.NODE_CITY?.trim(),country=env.NODE_COUNTRY;
 const protocol=env.NODE_PROTOCOL||'WireGuard',iface=env.NODE_INTERFACE,publicKey=env.NODE_PUBLIC_KEY,prefix=env.NODE_POOL;
 const capacity=Number(env.NODE_CAPACITY||'100'),enabled=env.NODE_ENABLE==='true',provision=env.NODE_PROVISION==='true';
 for(const key of ['NODE_ENABLE','NODE_PROVISION'])if(env[key]!==undefined&&!['true','false'].includes(env[key]))throw new Error('Invalid boolean setting');
 if(!name||name.length>80||!city||city.length>80||!/^[A-Z]{2}$/.test(country||'')||
 !['WireGuard','AmneziaWG'].includes(protocol)||!validInterface(iface)||!validPublicKey(publicKey)||!validPool(prefix)||
 !Number.isInteger(capacity)||capacity<1||capacity>253)throw new Error('Invalid node registration parameters');
 let awgProfile;
 if(env.NODE_AWG_PROFILE_JSON!==undefined){
  if(protocol!=='AmneziaWG'||!provision)throw new Error('AWG profile requires explicit AWG provisioning');
  try{awgProfile=validateAwgProfile(JSON.parse(env.NODE_AWG_PROFILE_JSON));}catch{throw new Error('Invalid AWG profile');}
 }
 const endpoint=env.NODE_ENDPOINT_IPV4||null,dns=env.NODE_DNS_IPV4||null;
 const port=env.NODE_ENDPOINT_PORT?Number(env.NODE_ENDPOINT_PORT):null;
 if((endpoint!==null||dns!==null||port!==null)&&(!validNodeIPv4(endpoint)||!validNodeIPv4(dns)||!Number.isInteger(port)||port<1||port>65535))
  throw new Error('Provide valid node endpoint IPv4, port and DNS IPv4 together');
 if(provision&&(enabled||(protocol==='AmneziaWG'&&!awgProfile)||!/^abyss[a-zA-Z0-9_-]{0,10}$/.test(iface)||!endpoint||!dns||!port))
  throw new Error('Provisioning requires a disabled dedicated configured node with endpoint and DNS');
 return {name,city,country,protocol,iface,publicKey,prefix,capacity,enabled,endpoint,dns,port,provision,...(awgProfile?{awgProfile}:{})};
}
