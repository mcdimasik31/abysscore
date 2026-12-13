BEGIN;
DO $$
DECLARE
 j uuid:='a0000000-0000-4000-8000-000000000071';
 actor uuid:='a0000000-0000-4000-8000-000000000072';
 sess uuid:='a0000000-0000-4000-8000-000000000073';
BEGIN
 INSERT INTO server_backup_jobs(id,actor_id,session_id,reason) VALUES(j,actor,sess,'fixture');
 IF NOT EXISTS(SELECT 1 FROM server_backup_jobs WHERE id=j AND action='create_backup') THEN RAISE EXCEPTION 'legacy default missing'; END IF;
 BEGIN
  INSERT INTO server_backup_jobs(id,actor_id,session_id,reason,action) VALUES('a0000000-0000-4000-8000-000000000074',actor,sess,'fixture','refresh_metrics');
  RAISE EXCEPTION 'parallel job allowed';
 EXCEPTION WHEN unique_violation THEN NULL;
 END;
 UPDATE server_backup_jobs SET status='succeeded',finished_at=now() WHERE id=j;
 BEGIN
  INSERT INTO server_backup_jobs(id,actor_id,session_id,reason,action) VALUES('a0000000-0000-4000-8000-000000000074',actor,sess,'fixture','stop_vpn');
  RAISE EXCEPTION 'unknown action allowed';
 EXCEPTION WHEN check_violation THEN NULL;
 END;
 INSERT INTO server_backup_jobs(id,actor_id,session_id,reason,action) VALUES('a0000000-0000-4000-8000-000000000074',actor,sess,'fixture','refresh_metrics');
END $$;
ROLLBACK;
