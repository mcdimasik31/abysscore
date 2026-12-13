-- Persistent, bounded admin alert inbox. No credentials or raw log messages.
CREATE TABLE IF NOT EXISTS server_alert_events (
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 event_key text NOT NULL UNIQUE CHECK(char_length(event_key) BETWEEN 1 AND 160),
 category text NOT NULL CHECK(category IN ('infrastructure','security','ssl','backup','operations')),
 severity text NOT NULL CHECK(severity IN ('info','warning','critical','recovery')),
 kind text NOT NULL CHECK(kind IN ('health','monitor','login_failures','backup_created','job_result')),
 subject text NOT NULL CHECK(char_length(subject) BETWEEN 1 AND 96),
 state text NOT NULL CHECK(state IN ('ok','warning','failed','unknown','succeeded','expired')),
 event_at timestamptz NOT NULL,
 created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS server_alert_events_recent ON server_alert_events(id DESC);
CREATE INDEX IF NOT EXISTS server_alert_events_time ON server_alert_events(created_at);
CREATE TABLE IF NOT EXISTS server_alert_reads (
 account_id uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
 event_id bigint NOT NULL REFERENCES server_alert_events(id) ON DELETE CASCADE,
 read_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(account_id,event_id)
);
CREATE TABLE IF NOT EXISTS server_alert_preferences (
 account_id uuid PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
 muted text[] NOT NULL DEFAULT '{}',
 CHECK(cardinality(muted)<=5 AND muted <@ ARRAY['infrastructure','security','ssl','backup','operations']::text[])
);
CREATE TABLE IF NOT EXISTS server_alert_monitor_state (
 singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
 state text NOT NULL CHECK(state IN ('ok','unknown')),
 changed_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS server_alert_seen (
 event_key text PRIMARY KEY CHECK(char_length(event_key) BETWEEN 1 AND 160),
 event_at timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS server_alert_seen_time ON server_alert_seen(event_at);
INSERT INTO server_alert_seen(event_key,event_at) SELECT event_key,event_at FROM server_alert_events ON CONFLICT DO NOTHING;
