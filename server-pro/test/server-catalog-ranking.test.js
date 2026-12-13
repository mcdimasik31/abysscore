import {test} from 'node:test';
import assert from 'node:assert/strict';
import {catalogEntry,rankCatalog} from '../src/server-catalog.js';
const row={id:'a',name:'Test',country_code:'DE',city:'Test',protocol:'WireGuard',
 health:'online',accepting_requests:true,provision_enabled:true,capacity:10,occupied:3,pending:2,
 endpoint_ipv4:'192.0.2.1',endpoint_port:51820,dns_ipv4:'10.90.4.1'};
test('catalog counts capacity and queue without exposing endpoint or keys',()=>{
 const result=catalogEntry(row);
 assert.equal(result.available,5);assert.equal(result.loadPercent,30);assert.equal(result.smartReady,true);
 assert.equal(result.endpoint_ipv4,undefined);
 assert.equal(catalogEntry({...row,capacity:null}).available,null);
 for(const patch of [{health:'unknown'},{provision_enabled:false},{accepting_requests:false},{pending:7},{endpoint_ipv4:null},{protocol:'AmneziaWG'}])
  assert.equal(catalogEntry({...row,...patch}).smartReady,false);
});
test('ranking favors eligible nodes, lower occupied slots and free capacity',()=>{
 const sorted=rankCatalog([{...row,id:'z',health:'offline',occupied:0},{...row,id:'b',occupied:5},{...row,id:'a'},{...row,id:'c',occupied:3,pending:1}]);
 assert.deepEqual(sorted.map(r=>r.id),['c','a','b','z']);
});
