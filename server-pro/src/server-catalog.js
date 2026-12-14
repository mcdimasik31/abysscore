import {confirmedAwgProfile} from './awg-profile.js';
import { validNodeIPv4 } from './node-utils.js';

// This estimates free address slots, not bandwidth, CPU load or network latency.
export function catalogEntry(row) {
  const capacity=Number.isInteger(row.capacity)?row.capacity:null;
  const occupied=capacity===null?null:Math.min(capacity,Math.max(0,Number(row.occupied)||0));
  const pending=capacity===null?null:Math.max(0,Number(row.pending)||0);
  const available=capacity===null?null:Math.max(0,capacity-occupied-pending);
  const loadPercent=capacity===null?null:Math.round(100*occupied/capacity);
  const smartReady=(row.protocol==='WireGuard'||confirmedAwgProfile(row)) && row.health==='online' && row.accepting_requests &&
    row.provision_enabled===true && available>0 && validNodeIPv4(row.endpoint_ipv4) &&
    Number.isInteger(row.endpoint_port) && row.endpoint_port>=1 && row.endpoint_port<=65535 &&
    validNodeIPv4(row.dns_ipv4);
  return {id:row.id,name:row.name,countryCode:row.country_code,city:row.city,protocol:row.protocol,
    health:row.health,checkedAt:row.health_checked_at,acceptingRequests:row.accepting_requests,
    capacity,occupied,pending,available,loadPercent,smartReady};
}

export function rankCatalog(rows) {
  return rows.map(catalogEntry).sort((a,b)=>
    Number(b.smartReady)-Number(a.smartReady) ||
    (a.loadPercent??101)-(b.loadPercent??101) ||
    (b.available??-1)-(a.available??-1) ||
    a.countryCode.localeCompare(b.countryCode) || a.city.localeCompare(b.city) ||
    a.name.localeCompare(b.name) || a.id.localeCompare(b.id));
}
