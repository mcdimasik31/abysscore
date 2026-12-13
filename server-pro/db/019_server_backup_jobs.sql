-- Fixed-purpose server operation queue; no command or path inputs.
CREATE TABLE IF NOT EXISTS server_backup_jobs (
 id uuid PRIMARY KEY,
 actor_id uuid NOT NULL,
 session_id uuid NOT NULL,
 reason text NOT NULL CHECK(char_length(reason) BETWEEN 3 AND 240),
 status text NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','running','succeeded','failed','expired')),
 created_at timestamptz NOT NULL DEFAULT now(),
 started_at timestamptz,
 finished_at timestamptz,
 CHECK((status IN ('pending','running'))=(finished_at IS NULL))
);
CREATE UNIQUE INDEX IF NOT EXISTS server_backup_one_active ON server_backup_jobs ((1)) WHERE status IN ('pending','running');
CREATE INDEX IF NOT EXISTS server_backup_recent ON server_backup_jobs(created_at DESC);
