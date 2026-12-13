CREATE TABLE IF NOT EXISTS admin_audit (
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 actor_id uuid,
 target_id uuid NOT NULL,
 action text NOT NULL CHECK(action IN ('bootstrap','block','unblock','grant_admin','remove_admin','revoke_sessions')),
 reason text NOT NULL CHECK(char_length(reason) BETWEEN 3 AND 240),
 created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS admin_audit_recent_idx ON admin_audit(id DESC);
