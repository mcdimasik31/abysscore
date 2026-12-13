BEGIN;
DO $$
DECLARE
 a uuid:='a0000000-0000-4000-8000-000000000001'; n uuid:='a0000000-0000-4000-8000-000000000002';
 r uuid:='a0000000-0000-4000-8000-000000000003'; p uuid:='a0000000-0000-4000-8000-000000000004';
 k text:=repeat('A',43)||'='; sk text:=repeat('B',43)||'='; g text:=repeat('a',64);
 t bigint:=floor(extract(epoch from clock_timestamp()))::bigint-60;
 s jsonb; total numeric;
BEGIN
 INSERT INTO accounts(id,username,password_hash) VALUES(a,'traffic_fixture','not-a-password');
 INSERT INTO vpn_servers(id,name,country_code,city,protocol) VALUES(n,'fixture','DE','fixture','WireGuard');
 INSERT INTO vpn_nodes(server_id,token_hash,interface_name,server_public_key,pool_prefix,capacity) VALUES(n,repeat('c',64),'wg0',sk,'10.99.0.0/24',10);
 INSERT INTO vpn_enrollment_requests(id,account_id,server_id,public_key,device_name) VALUES(r,a,n,k,'fixture');
 INSERT INTO vpn_managed_peers(id,request_id,server_id,public_key,slot,confirmed_state) VALUES(p,r,n,k,2,'present');
 s:=jsonb_build_array(jsonb_build_object('protocol','WireGuard','interface','wg0','server_key',sk,'generation',g,'at',t,'peers',jsonb_build_array(jsonb_build_object('public_key',k,'rx',100,'tx',200))));
 PERFORM ingest_local_vpn_traffic(s);
 IF EXISTS(SELECT 1 FROM vpn_traffic_daily WHERE account_id=a) THEN RAISE EXCEPTION 'baseline counted'; END IF;
 s:=jsonb_set(jsonb_set(jsonb_set(s,'{0,at}',to_jsonb(t+10)),'{0,peers,0,rx}','150'),'{0,peers,0,tx}','270');
 PERFORM ingest_local_vpn_traffic(s);
 PERFORM ingest_local_vpn_traffic(s);
 SELECT sum(rx+tx) INTO total FROM vpn_traffic_daily WHERE account_id=a;
 IF total IS DISTINCT FROM 120 THEN RAISE EXCEPTION 'delta/replay failed'; END IF;
 s:=jsonb_set(jsonb_set(s,'{0,at}',to_jsonb(t+20)),'{0,peers,0,rx}','10');
 PERFORM ingest_local_vpn_traffic(s);
 s:=jsonb_set(jsonb_set(s,'{0,at}',to_jsonb(t+30)),'{0,generation}',to_jsonb(repeat('b',64)));
 PERFORM ingest_local_vpn_traffic(s);
 -- Missing source invalidates the baseline even within the usual gap threshold.
 PERFORM ingest_local_vpn_traffic('[]'::jsonb);
 IF EXISTS(SELECT 1 FROM vpn_traffic_baselines WHERE peer_id=p) THEN RAISE EXCEPTION 'missing source retained baseline'; END IF;
 UPDATE vpn_managed_peers SET revoked=true WHERE id=p;
 s:=jsonb_set(jsonb_set(s,'{0,at}',to_jsonb(t+40)),'{0,peers,0,rx}','1000');
 PERFORM ingest_local_vpn_traffic(s);
 SELECT sum(rx+tx) INTO total FROM vpn_traffic_daily WHERE account_id=a;
 IF total IS DISTINCT FROM 120 THEN RAISE EXCEPTION 'reset/revocation counted'; END IF;
 IF EXISTS(SELECT 1 FROM vpn_traffic_baselines WHERE peer_id=p) THEN RAISE EXCEPTION 'revoked baseline retained'; END IF;
END $$;
ROLLBACK;
