#!/usr/bin/env python3
"""Root worker for fixed operations. No arbitrary command or argument from DB."""
import fcntl, os, re, subprocess, time
from pathlib import Path
from analytics import atomic, PRIVATE

BACKEND="/opt/abysscore/backend"
LOCK="/root/.local/state/abysscore/deploy.lock"
SQL=["docker","compose","-f",BACKEND+"/compose.yaml","--project-directory",BACKEND,"exec","-T","db","psql","-X","-qAt","-v","ON_ERROR_STOP=1","-U","abysscore","-d","abysscore"]
COMMANDS={
    "create_backup":(3600,["/bin/bash",BACKEND+"/ops/server-pro/backup-daily.sh"]),
    "refresh_metrics":(120,["/usr/bin/systemctl","start","abysscore-metrics.service"]),
    "restart_metrics_timer":(600,["/usr/bin/systemctl","restart","abysscore-metrics.timer"]),
    "verify_backup":(21600,["/usr/bin/flock","-n","/run/lock/abysscore-daily-backup.lock","/usr/bin/python3",BACKEND+"/ops/server-pro/verify-latest-backup.py"]),
}
UUID=re.compile(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}")

def query(sql):
    return subprocess.run(SQL+["-c",sql],cwd=BACKEND,capture_output=True,text=True,timeout=10,check=True).stdout.strip()

def claim():
    # A worker crash never automatically retries an operation whose outcome is unknown.
    query("UPDATE server_backup_jobs SET status='failed',finished_at=now() WHERE status='running'; UPDATE server_backup_jobs SET status='expired',finished_at=now() WHERE status='pending' AND (created_at<now()-interval '2 minutes' OR NOT EXISTS(SELECT 1 FROM accounts a JOIN sessions s ON s.account_id=a.id WHERE a.id=server_backup_jobs.actor_id AND a.role='superadmin' AND NOT a.disabled AND a.mfa_secret IS NOT NULL AND s.id=server_backup_jobs.session_id AND s.access_expires_at>now() AND s.refresh_expires_at>now())); DELETE FROM server_backup_jobs WHERE finished_at<now()-interval '90 days';")
    return query("UPDATE server_backup_jobs SET status='running',started_at=now() WHERE id=(SELECT j.id FROM server_backup_jobs j JOIN accounts a ON a.id=j.actor_id JOIN sessions s ON s.id=j.session_id AND s.account_id=a.id WHERE j.status='pending' AND j.created_at>=now()-interval '2 minutes' AND a.role='superadmin' AND NOT a.disabled AND a.mfa_secret IS NOT NULL AND s.access_expires_at>now() AND s.refresh_expires_at>now() ORDER BY j.created_at LIMIT 1 FOR UPDATE OF j SKIP LOCKED) RETURNING id,action;")

def finish(job,status):
    if not UUID.fullmatch(job) or status not in ("failed","succeeded"): raise ValueError("invalid result")
    query("UPDATE server_backup_jobs SET status='"+status+"',finished_at=now() WHERE id='"+job+"' AND status='running';")

def parse_claim(raw):
    job,action=raw.split("|")
    if not UUID.fullmatch(job) or action not in COMMANDS: raise ValueError("invalid job")
    return job,action

def execute():
    PRIVATE.mkdir(parents=True,exist_ok=True,mode=0o700)
    PRIVATE.chmod(0o700)
    raw=claim()
    if not raw:return
    job,action=parse_claim(raw)
    cooldown,command=COMMANDS[action]
    # Preserve the old marker name for existing backup installations.
    marker=PRIVATE/("manual-backup-cooldown" if action=="create_backup" else "control-"+action+"-cooldown")
    status="failed"
    try:
        try:
            import json
            last=int(json.loads(marker.read_text())["at"])
        except FileNotFoundError:last=0
        now=int(time.time())
        if last>now or now-last<cooldown:return
        atomic(marker,{"at":now},0o600)
        # Exact predeclared argv; no reason, username, path or shell fragment from a job.
        subprocess.run(command,cwd=BACKEND,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        status="succeeded"
    finally:
        finish(job,status)
        print("SERVER PRO CONTROL",action,status,flush=True)

def main():
    os.umask(0o077)
    # Share the operator deployment lock; independent worker lock prevents duplicate workers.
    Path(LOCK).parent.mkdir(parents=True,exist_ok=True,mode=0o700)
    with open(LOCK,"a") as deploy,open("/run/lock/abysscore-backup-worker.lock","a") as worker:
        try:
            fcntl.flock(deploy,fcntl.LOCK_EX|fcntl.LOCK_NB)
            fcntl.flock(worker,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:return
        execute()
if __name__=="__main__":main()
