import {test} from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes,randomUUID} from 'node:crypto';
import {createPool} from '../src/db.js';
import {makeApp} from './fixtures/legacy-app.js';
import {hashToken} from '../src/security.js';
test('catalog counts tombstones, reserved addresses and waiting requests once',{skip:!process.env.DATABASE_URL},async()=>{
 const pool=createPool(),app=await makeApp(pool);
 const username='smart_'+randomBytes(8).toString('hex'),id=randomUUID(),key=randomBytes(32).toString('base64'),token=randomBytes(32).toString('base64url');
 const req=(method,url,payload,authorization)=>app.inject({method,url,...(payload?{payload}:{}),headers:authorization?{authorization}:{}});
 try{
  await pool.query("INSERT INTO vpn_servers(id,name,country_code,city,protocol,enabled,accepting_requests,health,health_checked_at) VALUES($1,'CI','DE','Test','WireGuard',true,true,'online',now())",[id]);
  await pool.query("INSERT INTO vpn_nodes(server_id,token_hash,interface_name,server_public_key,pool_prefix,capacity,provision_enabled,endpoint_ipv4,endpoint_port,dns_ipv4) VALUES($1,$2,'abyss0',$3,'10.92.4',4,true,'192.0.2.1',51820,'10.92.4.1')",[id,hashToken(token),key]);
  const reg=await req('POST','/v1/auth/register',{username,password:'unique test password'});assert.equal(reg.statusCode,201);
  const account=reg.json().account.id,auth='Bearer '+reg.json().accessToken;
  const peer=randomUUID(),pending=randomUUID(),old=randomUUID(),pk=randomBytes(32).toString('base64');
  await pool.query("INSERT INTO vpn_enrollment_requests(id,account_id,server_id,public_key,device_name) VALUES($1,$2,$3,$4,'CI'),($5,$2,$3,$6,'CI')",[peer,account,id,pk,pending,randomBytes(32).toString('base64')]);
  await pool.query('INSERT INTO vpn_address_reservations(request_id,server_id,slot) VALUES($1,$2,2)',[peer,id]);
  await pool.query('INSERT INTO vpn_managed_peers(id,request_id,server_id,public_key,slot) VALUES($1,$1,$2,$3,2)',[peer,id,pk]);
  await pool.query('INSERT INTO vpn_managed_peers(id,server_id,public_key,slot,revoked) VALUES($1,$2,$3,3,true)',[old,id,randomBytes(32).toString('base64')]);
  const response=await req('GET','/v1/vpn/servers',null,auth);assert.equal(response.statusCode,200);
  const entry=response.json().servers.find(s=>s.id===id);
  assert.equal(entry.occupied,2);assert.equal(entry.pending,1);assert.equal(entry.available,1);assert.equal(entry.loadPercent,50);assert.equal(entry.smartReady,true);
  await pool.query("UPDATE vpn_servers SET health_checked_at=now()-interval '3 minutes' WHERE id=$1",[id]);
  const stale=(await req('GET','/v1/vpn/servers',null,auth)).json().servers.find(s=>s.id===id);
  assert.equal(stale.health,'unknown');assert.equal(stale.smartReady,false);
 }finally{await app.close();await pool.query('DELETE FROM accounts WHERE username=$1',[username]);await pool.query('DELETE FROM vpn_managed_peers WHERE server_id=$1',[id]);await pool.query('DELETE FROM vpn_servers WHERE id=$1',[id]);await pool.end();}
});
