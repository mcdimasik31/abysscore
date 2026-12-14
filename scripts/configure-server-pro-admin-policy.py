#!/usr/bin/env python3
"""Configure password-based administration, preserving voluntary and existing MFA."""
import argparse
import copy
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import signal
import stat
import tempfile
import time
import urllib.request

LIVE = Path("/opt/abysscore/backend")
STATUS = Path("/root/abysscore-admin-policy-status.json")
BACKUPS = Path("/root/abysscore-admin-policy-backups")
HELPER_SHA256 = "043e3fba0e04db30dcfc754f8d67b458907bd57d5892f18d7a0a8236037076ec"
FLAGS = {"ABYSSCORE_PASSWORD_ONLY": "true", "ABYSSCORE_OPTIONAL_MFA_SETUP": "true"}

class Failure(Exception):
    pass

def helper():
    path = Path(__file__).with_name("maintain-server-pro-accounts.py")
    content = path.read_bytes().replace(b"\r\n", b"\n")
    if hashlib.sha256(content).hexdigest() != HELPER_SHA256:
        raise Failure("reviewed_operator_helper_required")
    spec = importlib.util.spec_from_file_location("operator_helper", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

def patched_environment(data):
    text = data.decode("utf-8")
    lines = []
    for line in text.splitlines(keepends=True):
        match = re.match(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=", line)
        if not match or match[1] not in FLAGS:
            lines.append(line)
    result = "".join(lines)
    if result and not result.endswith("\n"):
        result += "\n"
    return (result+"".join(key+"="+value+"\n" for key,value in FLAGS.items())).encode()

def same_plan(before, after):
    left, right = copy.deepcopy(before), copy.deepcopy(after)
    for model in (left, right):
        for key in FLAGS:
            model["services"]["api"]["environment"].pop(key, None)
    if left != right:
        raise Failure("unexpected_compose_change")
    if any(after["services"]["api"]["environment"].get(k) != v for k,v in FLAGS.items()):
        raise Failure("policy_not_connected_to_compose")

def effective_environment(configured, actual, defaults):
    configured = {k:str(v) for k,v in configured.items() if v is not None}
    if any(actual.get(k) != v for k,v in configured.items()):
        raise Failure("compose_environment_mismatch")
    if any(k not in configured and defaults.get(k) != v for k,v in actual.items()):
        raise Failure("unrecorded_container_environment")

def atomic_write(path, data):
    path = Path(path)
    fd, temporary = tempfile.mkstemp(prefix=".admin-policy-", dir=path.parent)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)

def reason(error):
    text = str(error)
    return text if re.fullmatch(r"[a-z][a-z0-9_]{2,80}", text) else "operation_failed"

def execute(ops):
    try:
        ops.preflight()
        if ops.already:
            ops.verify()
            return ops.finish("already_configured")
        ops.backup()
        ops.stage()
        ops.validate()
        ops.restart()
        ops.verify()
        return ops.finish("installed")
    except Exception as error:
        if ops.dirty:
            try:
                ops.rollback()
                return ops.finish("rolled_back", reason(error))
            except Exception:
                return ops.finish("needs_review", reason(error))
        return ops.finish("failed_before_changes", reason(error))

class Policy:
    def __init__(self, base):
        self.base = base
        self.dirty = False
        self.restarted = False
        self.folder = None
        self.already = False
        self.compose = ["docker", "compose", "--project-name", "backend",
                        "--project-directory", str(LIVE), "--env-file", str(LIVE/".env"),
                        "-f", str(LIVE/"compose.yaml"), "-f", str(LIVE/"compose.server-pro.yaml")]

    def model(self):
        return json.loads(self.base.call(self.compose+["config","--format","json"]))

    def preflight(self):
        self.identity = self.base.verify_runtime()
        self.old = self.base.inspect(self.base.API)
        labels = self.old["Config"].get("Labels") or {}
        expected = ",".join(str(LIVE/name) for name in ("compose.yaml","compose.server-pro.yaml"))
        if (labels.get("com.docker.compose.project.working_dir") != str(LIVE)
                or labels.get("com.docker.compose.project.config_files") != expected
                or labels.get("com.docker.compose.project.environment_file","") not in ("",str(LIVE/".env"))):
            raise Failure("compose_invocation_requires_review")
        for path in (LIVE, LIVE/".env", LIVE/"compose.yaml", LIVE/"compose.server-pro.yaml"):
            if path.is_symlink():
                raise Failure("unexpected_source_symlink")
        env_file = LIVE/".env"
        mode = env_file.stat()
        if mode.st_uid != 0 or stat.S_IMODE(mode.st_mode)&0o077:
            raise Failure("environment_file_not_private")
        self.before = self.model()
        defaults = self.base.env_map(self.base.inspect(self.old["Image"]))
        effective_environment(self.before["services"]["api"]["environment"],
                              self.base.env_map(self.old), defaults)
        image = self.base.inspect(self.old["Config"]["Image"])
        if image["Id"] != self.old["Image"]:
            raise Failure("api_image_tag_changed")
        self.old_env = env_file.read_bytes()
        self.new_env = patched_environment(self.old_env)
        self.already = all(self.base.env_map(self.old).get(k)==v for k,v in FLAGS.items())

    def backup(self):
        if BACKUPS.is_symlink():
            raise Failure("unexpected_backup_directory")
        BACKUPS.mkdir(mode=0o700, exist_ok=True)
        os.chmod(BACKUPS, 0o700)
        name = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")+"-"+secrets.token_hex(8)
        self.folder = BACKUPS/name
        self.folder.mkdir(mode=0o700)
        atomic_write(self.folder/"before.env", self.old_env)
        atomic_write(self.folder/"image-id", self.old["Image"].encode())

    def stage(self):
        if (LIVE/".env").read_bytes() != self.old_env:
            raise Failure("environment_changed_during_preflight")
        atomic_write(LIVE/".env", self.new_env)
        self.dirty = True

    def validate(self):
        self.after = self.model()
        same_plan(self.before, self.after)

    def restart(self):
        self.restarted = True
        self.base.call(self.compose+["up","-d","--no-deps","--no-build","--pull","never",
                                     "--force-recreate","--wait","--wait-timeout","90","api"], timeout=160)

    def verify(self):
        identity = self.base.verify_runtime()
        current = self.base.inspect(self.base.API)
        if identity[1:] != self.identity[1:] or current["Image"] != self.old["Image"]:
            raise Failure("runtime_identity_changed")
        if any(self.base.env_map(current).get(k)!=v for k,v in FLAGS.items()):
            raise Failure("runtime_policy_mismatch")
        model = self.model()
        if not self.already:
            same_plan(self.before, model)
        effective_environment(model["services"]["api"]["environment"],
                              self.base.env_map(current),
                              self.base.env_map(self.base.inspect(current["Image"])))
        code = ("const p=await import('./src/auth-policy.js');"
                "if(!p.passwordOnlyMode()||!p.mfaSetupAllowed())process.exit(1);"
                "console.log('POLICY_READY')")
        if self.base.call(["docker","exec",self.base.API,"node","--input-type=module","-e",code]).strip()!=b"POLICY_READY":
            raise Failure("runtime_policy_not_ready")
        with urllib.request.urlopen("http://127.0.0.1:18080/health",timeout=10) as response:
            if response.status!=200 or json.load(response).get("status")!="ok":
                raise Failure("api_health_failed")

    def rollback(self):
        atomic_write(LIVE/".env", self.old_env)
        if self.model() != self.before:
            raise Failure("rollback_compose_mismatch")
        if self.restarted:
            self.restart()
        current = self.base.inspect(self.base.API)
        if current["Image"] != self.old["Image"]:
            raise Failure("rollback_image_mismatch")
        effective_environment(self.before["services"]["api"]["environment"],
                              self.base.env_map(current),
                              self.base.env_map(self.base.inspect(current["Image"])))
        if self.base.verify_runtime()[1:] != self.identity[1:]:
            raise Failure("rollback_database_changed")

    def finish(self, status, failure=None):
        value = {"status":status,"backupPath":str(self.folder) if self.folder else None}
        if status in ("installed","already_configured"):
            value.update(passwordBasedAdministration=True,voluntaryMfaSetup=True,
                         existingFactorsPreserved=True,apiHealthy=True,databaseUnchanged=True)
        if failure:
            value["reason"] = failure
        atomic_write(STATUS, json.dumps(value,indent=2).encode())
        return value

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--apply",action="store_true")
    mode.add_argument("--status",action="store_true")
    args = parser.parse_args()
    if os.name!="posix" or os.geteuid()!=0:
        raise Failure("root_required")
    os.umask(0o077)
    if args.status:
        print(STATUS.read_text() if STATUS.is_file() and not STATUS.is_symlink() else '{"status":"not_started"}')
        return 0
    import fcntl
    with open("/run/abysscore-account-maintenance.lock","a") as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        signal.signal(signal.SIGHUP,signal.SIG_IGN)
        def interrupted(*unused):
            raise InterruptedError()
        signal.signal(signal.SIGTERM,interrupted)
        signal.signal(signal.SIGINT,interrupted)
        result = execute(Policy(helper()))
        print(json.dumps(result,indent=2))
        return 0 if result["status"] in ("installed","already_configured") else 1

if __name__=="__main__":
    try:
        raise SystemExit(main())
    except Exception as error:
        print(json.dumps({"status":"failed_before_changes","reason":reason(error)}))
        raise SystemExit(1)
