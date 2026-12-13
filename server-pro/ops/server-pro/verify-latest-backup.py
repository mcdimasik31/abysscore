#!/usr/bin/env python3
"""Operator-only restore drill of the newest daily backup; publish metadata only."""
import os, re, subprocess, time, shutil
from pathlib import Path
from analytics import atomic, BACKUPS, PRIVATE

def resources_ok(free,archive_size,available_ram):
    return free>=max(2*1024**3,archive_size*4) and available_ram>=768*1024**2

def main():
    os.umask(0o077)
    candidates=[]
    for p in BACKUPS.iterdir():
        if not re.fullmatch(r"abysscore-\d{8}T\d{6}Z-[A-Za-z0-9]+",p.name) or p.is_symlink() or not p.is_dir(): continue
        dump=p/"database.dump"
        if dump.is_file() and not dump.is_symlink():
            candidates.append(p)
    if not candidates: raise SystemExit("No daily backups")
    p=max(candidates,key=lambda x:x.name)
    dump=p/"database.dump"
    before=dump.stat()
    ram=next(int(line.split()[1])*1024 for line in Path("/proc/meminfo").read_text().splitlines() if line.startswith("MemAvailable:"))
    docker_root=subprocess.run(["docker","info","--format","{{.DockerRootDir}}"],capture_output=True,text=True,check=True,timeout=5).stdout.strip()
    if not docker_root.startswith("/") or not resources_ok(shutil.disk_usage(docker_root).free,before.st_size,ram):
        raise SystemExit("Insufficient free resources for restore drill")
    subprocess.run(["/usr/bin/timeout","--signal=TERM","--kill-after=30s","900s","bash","/opt/abysscore/backend/ops/restore-drill.sh",str(p)],check=True)
    after=dump.stat()
    if (before.st_size,before.st_mtime_ns,before.st_ino)!=(after.st_size,after.st_mtime_ns,after.st_ino):
        raise SystemExit("Archive changed during restore drill")
    PRIVATE.mkdir(parents=True,exist_ok=True,mode=0o700)
    PRIVATE.chmod(0o700)
    atomic(PRIVATE/"restore.json",{"archive":p.name,"bytes":after.st_size,"mtimeNs":after.st_mtime_ns,"verifiedAt":int(time.time())},0o600)
    print("SERVER PRO RESTORE VERIFIED")
if __name__=="__main__": main()
