-- Observed traffic, not billing. First sample/reset establishes a baseline.
CREATE TABLE IF NOT EXISTS vpn_traffic_baselines (
 peer_id uuid PRIMARY KEY REFERENCES vpn_managed_peers(id) ON DELETE CASCADE,
 account_id uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
 request_id uuid NOT NULL REFERENCES vpn_enrollment_requests(id) ON DELETE CASCADE,
 generation text NOT NULL CHECK(generation ~ '^[0-9a-f]{64}$'),
 sampled_at timestamptz NOT NULL,
 rx numeric(20,0) NOT NULL CHECK(rx>=0),
 tx numeric(20,0) NOT NULL CHECK(tx>=0)
);
CREATE TABLE IF NOT EXISTS vpn_traffic_daily (
 account_id uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
 day date NOT NULL,
 protocol text NOT NULL CHECK(protocol IN ('WireGuard','AmneziaWG')),
 rx numeric(30,0) NOT NULL DEFAULT 0 CHECK(rx>=0),
 tx numeric(30,0) NOT NULL DEFAULT 0 CHECK(tx>=0),
 intervals integer NOT NULL DEFAULT 0 CHECK(intervals>=0),
 PRIMARY KEY(account_id,day,protocol)
);
CREATE INDEX IF NOT EXISTS vpn_traffic_daily_day ON vpn_traffic_daily(day);
CREATE TABLE IF NOT EXISTS vpn_traffic_collector (
 singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
 sampled_at timestamptz NOT NULL,
 matched integer NOT NULL CHECK(matched>=0),
 unmatched integer NOT NULL CHECK(unmatched>=0),
 sources integer NOT NULL CHECK(sources BETWEEN 0 AND 2)
);

CREATE OR REPLACE FUNCTION ingest_local_vpn_traffic(samples jsonb)
RETURNS void LANGUAGE plpgsql AS $$
DECLARE
 source record; p record; mapping record; prev vpn_traffic_baselines%ROWTYPE;
 node_id uuid; node_count integer; seen uuid[] := ARRAY[]::uuid[];
 matched_count integer:=0; unmatched_count integer:=0; source_count integer:=0;
 observed_at timestamptz; t timestamptz:=clock_timestamp();
BEGIN
 IF jsonb_typeof(samples) IS DISTINCT FROM 'array' OR jsonb_array_length(samples)>2 THEN RAISE EXCEPTION 'invalid traffic batch'; END IF;
 PERFORM pg_advisory_xact_lock(87956009);
 FOR source IN SELECT * FROM jsonb_to_recordset(samples) AS x(protocol text,interface text,server_key text,generation text,at bigint,peers jsonb)
 LOOP
  IF source.protocol IS NULL OR source.interface IS NULL OR source.server_key IS NULL OR source.generation IS NULL OR source.protocol NOT IN ('WireGuard','AmneziaWG') OR source.interface !~ '^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$' OR source.server_key !~ '^[A-Za-z0-9+/]{43}=$' OR source.generation !~ '^[0-9a-f]{64}$'
    OR jsonb_typeof(source.peers) IS DISTINCT FROM 'array' OR jsonb_array_length(source.peers)>253 OR source.at IS NULL THEN RAISE EXCEPTION 'invalid traffic source'; END IF;
  observed_at:=to_timestamp(source.at);
  IF observed_at<t-interval '2 minutes' OR observed_at>t+interval '5 seconds' THEN RAISE EXCEPTION 'stale traffic sample'; END IF;
  source_count:=source_count+1;
  SELECT count(*)::int INTO node_count FROM vpn_nodes n JOIN vpn_servers s ON s.id=n.server_id
   WHERE n.server_public_key=source.server_key AND n.interface_name=source.interface AND s.protocol=source.protocol;
  IF node_count<>1 THEN unmatched_count:=unmatched_count+jsonb_array_length(source.peers); CONTINUE; END IF;
  SELECT n.server_id INTO node_id FROM vpn_nodes n JOIN vpn_servers s ON s.id=n.server_id
   WHERE n.server_public_key=source.server_key AND n.interface_name=source.interface AND s.protocol=source.protocol;
  IF node_id=ANY(seen) THEN RAISE EXCEPTION 'duplicate source'; END IF;
  seen:=array_append(seen,node_id);
  FOR p IN SELECT * FROM jsonb_to_recordset(source.peers) AS x(public_key text,rx numeric,tx numeric)
  LOOP
   IF p.public_key IS NULL OR p.public_key !~ '^[A-Za-z0-9+/]{43}=$' OR p.rx IS NULL OR p.tx IS NULL OR p.rx<0 OR p.tx<0 OR p.rx>18446744073709551615 OR p.tx>18446744073709551615 OR trunc(p.rx)<>p.rx OR trunc(p.tx)<>p.tx THEN RAISE EXCEPTION 'invalid peer counters'; END IF;
   SELECT m.id AS peer_id,r.account_id,r.id AS request_id INTO mapping
    FROM vpn_managed_peers m JOIN vpn_enrollment_requests r ON r.id=m.request_id AND r.server_id=m.server_id AND r.public_key=m.public_key
    JOIN accounts a ON a.id=r.account_id
    WHERE m.server_id=node_id AND m.public_key=p.public_key AND NOT m.revoked AND m.confirmed_state='present' AND NOT a.disabled
    FOR UPDATE OF m,r;
   IF NOT FOUND THEN unmatched_count:=unmatched_count+1; CONTINUE; END IF;
   matched_count:=matched_count+1;
   SELECT * INTO prev FROM vpn_traffic_baselines WHERE peer_id=mapping.peer_id FOR UPDATE;
   IF FOUND AND observed_at<=prev.sampled_at THEN CONTINUE; END IF;
   IF prev.peer_id IS NOT NULL AND prev.account_id=mapping.account_id AND prev.request_id=mapping.request_id
    AND prev.generation=source.generation AND observed_at-prev.sampled_at<=interval '150 seconds'
    AND p.rx>=prev.rx AND p.tx>=prev.tx THEN
     INSERT INTO vpn_traffic_daily(account_id,day,protocol,rx,tx,intervals)
      VALUES(mapping.account_id,(observed_at AT TIME ZONE 'UTC')::date,source.protocol,p.rx-prev.rx,p.tx-prev.tx,1)
      ON CONFLICT(account_id,day,protocol) DO UPDATE SET rx=vpn_traffic_daily.rx+EXCLUDED.rx,tx=vpn_traffic_daily.tx+EXCLUDED.tx,intervals=vpn_traffic_daily.intervals+1;
   END IF;
   INSERT INTO vpn_traffic_baselines(peer_id,account_id,request_id,generation,sampled_at,rx,tx)
    VALUES(mapping.peer_id,mapping.account_id,mapping.request_id,source.generation,observed_at,p.rx,p.tx)
    ON CONFLICT(peer_id) DO UPDATE SET account_id=EXCLUDED.account_id,request_id=EXCLUDED.request_id,generation=EXCLUDED.generation,sampled_at=EXCLUDED.sampled_at,rx=EXCLUDED.rx,tx=EXCLUDED.tx;
  END LOOP;
  -- Remove baselines for absent or no longer attributable peers on this successful source.
  DELETE FROM vpn_traffic_baselines b USING vpn_managed_peers m WHERE b.peer_id=m.id AND m.server_id=node_id AND b.sampled_at<observed_at;
 END LOOP;
 -- A failed/missing source must not accrue an interval across an unobserved reset.
 DELETE FROM vpn_traffic_baselines b USING vpn_managed_peers m WHERE b.peer_id=m.id AND NOT(m.server_id=ANY(seen));
 DELETE FROM vpn_traffic_baselines WHERE sampled_at<t-interval '150 seconds';
 DELETE FROM vpn_traffic_daily WHERE day<(t AT TIME ZONE 'UTC')::date-89;
 INSERT INTO vpn_traffic_collector(singleton,sampled_at,matched,unmatched,sources)
  VALUES(true,t,matched_count,unmatched_count,source_count)
  ON CONFLICT(singleton) DO UPDATE SET sampled_at=EXCLUDED.sampled_at,matched=EXCLUDED.matched,unmatched=EXCLUDED.unmatched,sources=EXCLUDED.sources;
END;
$$;
