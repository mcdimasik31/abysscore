import {confirmedAwgProfile,openAwgProfile} from './awg-profile.js';
import { validPublicKey,validPool,validNodeIPv4,freshTimestamp } from './node-utils.js';
export function connectionParameters(row){
  if(!row||!['WireGuard','AmneziaWG'].includes(row.protocol)||!row.enabled||!row.provision_enabled||row.revoked||
    row.health!=='online'||row.confirmed_state!=='present'||!row.confirmed_at||!row.health_checked_at||
    !freshTimestamp(row.confirmed_at)||!freshTimestamp(row.health_checked_at)||
    !validPool(row.pool_prefix)||!Number.isInteger(row.slot)||row.slot<2||row.slot>254||
    !validPublicKey(row.public_key)||!validPublicKey(row.server_public_key)||
    !validNodeIPv4(row.endpoint_ipv4)||!validNodeIPv4(row.dns_ipv4)||
    !Number.isInteger(row.endpoint_port)||row.endpoint_port<1||row.endpoint_port>65535)return null;
  let awgProfile;
  if(row.protocol==='AmneziaWG'){
    if(!confirmedAwgProfile(row))return null;
    awgProfile=openAwgProfile(row.awg_profile_ciphertext,row.awg_profile_hash,row.server_id);
    if(!awgProfile)return null;
  }
  return {requestId:row.id,serverId:row.server_id,clientPublicKey:row.public_key,serverPublicKey:row.server_public_key,
    protocol:row.protocol,...(awgProfile?{awgProfile}:{}),address:row.pool_prefix+'.'+row.slot+'/32',endpoint:row.endpoint_ipv4+':'+row.endpoint_port,dns:row.dns_ipv4};
}
