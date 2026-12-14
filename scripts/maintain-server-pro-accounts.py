#!/usr/bin/env python3
"""SSH operator maintenance for SERVER PRO 027; never an HTTP endpoint."""
import argparse
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
from urllib.parse import unquote, urlsplit

HELPER_SHA256 = "b31e0b86336399c64706e969167576f7f75cbcafaf0f82470570326a6f890219"
REVIEWED = {
    "src/db.js": "f48e13d4d1937851845f988a711cca615e14ec8e2a04b9d81fd908159db3e108",
    "src/subscriptions.js": "d92e34cc8d6c20a316d58fb5924f79c33992e8870ed4206f9711746e6e7dc4bd",
    "src/auth-policy.js": "902d15f3a2b4dc165fd555a9e80c0c96a398452a4987b9aef46af052c632d76e",
}
BASE = Path("/root/abysscore-account-maintenance")
API, DB = "backend-api-1", "backend-db-1"

class Failure(Exception):
    pass

def call(args, *, data=None, output=None, timeout=30):
    result = subprocess.run(args, input=data, stdout=output or subprocess.PIPE,
                            stderr=subprocess.PIPE, timeout=timeout, check=False)
    if result.returncode:
        # Docker/PG errors can include credentials or row values. Do not echo them.
        raise Failure("operator_command_failed")
    return result.stdout

def inspect(name):
    return json.loads(call(["docker", "inspect", name]))[0]

def env_map(info):
    return dict(item.split("=", 1) for item in info["Config"]["Env"] if "=" in item)

def private_json(path, value):
    with open(path, "x", encoding="utf-8", opener=lambda p, f: os.open(p, f, 0o600)) as stream:
        json.dump(value, stream, indent=2)
        stream.write("\n")

def verify_runtime():
    api, db = inspect(API), inspect(DB)
    for info in (api, db):
        labels = info["Config"].get("Labels") or {}
        if labels.get("com.docker.compose.project") != "backend" or not info["State"]["Running"]:
            raise Failure("unexpected_compose_project")
    if api["Config"].get("WorkingDir") != "/app":
        raise Failure("unexpected_runtime_directory")
    if (api["State"].get("Health") or {}).get("Status") != "healthy":
        raise Failure("api_not_healthy")
    ae, de = env_map(api), env_map(db)
    url = urlsplit(ae.get("DATABASE_URL", ""))
    aliases = set()
    for network in db["NetworkSettings"]["Networks"].values():
        aliases.update(network.get("Aliases") or [])
    common = set(api["NetworkSettings"]["Networks"]) & set(db["NetworkSettings"]["Networks"])
    if (url.scheme not in ("postgres", "postgresql") or not common or url.hostname not in aliases
            or url.port not in (None, 5432) or unquote(url.path[1:]) != de.get("POSTGRES_DB")
            or unquote(url.username or "") != de.get("POSTGRES_USER")
            or unquote(url.password or "") != de.get("POSTGRES_PASSWORD")):
        raise Failure("database_identity_mismatch")
    script = """import fs from 'node:fs';import{createHash}from'node:crypto';
const files=JSON.parse(process.env.ABYSSCORE_REVIEW_FILES);
console.log(JSON.stringify(Object.fromEntries(files.map(p=>[p,createHash('sha256').update(fs.readFileSync(p,'utf8').replaceAll('\\r\\n','\\n')).digest('hex')]))));"""
    actual = json.loads(call(["docker", "exec", "-i", "-e",
        "ABYSSCORE_REVIEW_FILES="+json.dumps(list(REVIEWED)), API,
        "node", "--input-type=module"], data=script.encode()))
    if actual != REVIEWED:
        raise Failure("runtime_source_mismatch")
    return api["Id"], db["Id"], de["POSTGRES_USER"], de["POSTGRES_DB"]

def run_helper(program, options):
    args = ["docker", "exec", "-i", "-e", "ABYSSCORE_ACCOUNT_MAINTENANCE_RUN=true",
            "-e", "ABYSSCORE_ACCOUNT_MAINTENANCE_OPTIONS="+json.dumps(options),
            API, "node", "--input-type=module"]
    # Preserve only the helper's explicit redacted reason, never arbitrary stderr.
    result = subprocess.run(args, input=program, capture_output=True, timeout=90)
    if result.returncode:
        try:
            reason = json.loads(result.stderr.decode()).get("reason")
        except (ValueError, UnicodeError):
            reason = None
        raise Failure(reason if reason and reason.replace("_", "").isalnum() else "account_operation_failed")
    return json.loads(result.stdout)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--remove-user", required=True)
    parser.add_argument("--admin-user", required=True)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--check", action="store_true")
    group.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    if os.geteuid() != 0:
        raise Failure("root_required")
    os.umask(0o077)
    program = Path(__file__).with_suffix(".mjs").read_bytes().replace(b"\r\n", b"\n")
    if hashlib.sha256(program).hexdigest() != HELPER_SHA256:
        raise Failure("maintenance_helper_mismatch")
    identity = verify_runtime()
    options = dict(removeUser=args.remove_user, adminUser=args.admin_user, familyDays=7, apply=False)
    checked = run_helper(program, options)
    if not args.apply or checked["status"] == "already_applied":
        print(json.dumps(checked, indent=2))
        return
    if checked["status"] != "ready":
        raise Failure("account_check_not_ready")
    # Serialize operator runs; API transactions also use the existing admin DB lock.
    with open("/run/abysscore-account-maintenance.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        checked = run_helper(program, options)
        if checked["status"] == "already_applied":
            print(json.dumps(checked, indent=2))
            return
        if verify_runtime() != identity:
            raise Failure("runtime_identity_changed")
        if BASE.is_symlink():
            raise Failure("unexpected_backup_directory")
        BASE.mkdir(mode=0o700, exist_ok=True)
        os.chmod(BASE, 0o700)
        if shutil.disk_usage(BASE).free < 256*1024*1024:
            raise Failure("insufficient_backup_space")
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        folder = BASE/(stamp+"-"+secrets.token_hex(8))
        folder.mkdir(mode=0o700)
        private_json(folder/"check.json", checked)
        dump = folder/"before.dump"
        with open(dump, "xb", opener=lambda p, f: os.open(p, f, 0o600)) as stream:
            call(["docker", "exec", DB, "pg_dump", "-U", identity[2], "-d", identity[3], "-Fc"],
                 output=stream, timeout=180)
        if dump.stat().st_size < 1024:
            raise Failure("invalid_backup")
        with open(dump, "rb") as stream:
            result = subprocess.run(["docker", "exec", "-i", DB, "pg_restore", "--list"],
                                    stdin=stream, capture_output=True, timeout=60)
        if result.returncode:
            raise Failure("backup_archive_check_failed")
        if verify_runtime() != identity:
            raise Failure("runtime_identity_changed")
        options.update(apply=True, expected=checked["identity"])
        try:
            result = run_helper(program, options)
        except Exception:
            private_json(folder/"status.json", {"status": "needs_review", "backupPath": str(folder)})
            # No automatic restore over a potentially committed operation.
            raise
        result.update(backupPath=str(folder), dumpSha256=hashlib.sha256(dump.read_bytes()).hexdigest(),
                      backupArchiveChecked=True)
        private_json(folder/"status.json", result)
        print(json.dumps(result, indent=2))

if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        # No tracebacks containing environment variables or PG error detail.
        reason = str(error) if isinstance(error, Failure) else "operator_preflight_failed"
        print(json.dumps({"status": "failed", "reason": reason}))
        sys.exit(1)
