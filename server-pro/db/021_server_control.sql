-- Expand the existing single-operation queue; preserve old backup jobs.
ALTER TABLE server_backup_jobs ADD COLUMN IF NOT EXISTS action text NOT NULL DEFAULT 'create_backup';
DO $$ BEGIN
 IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname='server_backup_jobs_action_check' AND conrelid='server_backup_jobs'::regclass) THEN
  ALTER TABLE server_backup_jobs ADD CONSTRAINT server_backup_jobs_action_check
   CHECK(action IN ('create_backup','refresh_metrics','restart_metrics_timer','verify_backup'));
 END IF;
END $$;
CREATE INDEX IF NOT EXISTS server_jobs_action_recent ON server_backup_jobs(action,created_at DESC);
