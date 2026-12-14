#!/usr/bin/env python3
"""Deploy the rehearsed SERVER PRO 028 image; preserve live data and original environment."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import signal
import stat
import subprocess
import time
import urllib.parse
import urllib.request

ROOT=Path("/root/abysscore-update-028")
STATUS=Path("/root/abysscore-update-028-status.json")
REHEARSAL_STATUS=Path("/root/abysscore-rehearsal-028-status.json")
REHEARSAL_ROOT=Path("/root/abysscore-rehearsal-028")
HELPER_BLOB="aa0855debdb5e64518a37a29aef55f5b46c1fed6"
TARGET="afb74466d84c79ce46b2ed55a73c36a28160d074"
MARKER=b"MIGRATION_028_COMMITTED"


def helper():
    path=Path(__file__).with_name("rehearse-server-pro-028.py")
    data=path.read_bytes().replace(b"\r\n",b"\n")
    if hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()!=HELPER_BLOB:
        raise RuntimeError("rehearsal_helper_version_mismatch")
    spec=importlib.util.spec_from_file_location("rehearsal028",path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module


def localhost_url(value):
    parts=urllib.parse.urlsplit(value)
    if parts.scheme not in ("postgresql","postgres") or parts.hostname!="db" or parts.port!=5432 or parts.query or parts.fragment or "@" not in parts.netloc:
        raise RuntimeError("database_url_requires_review")
    return urllib.parse.urlunsplit((parts.scheme,parts.netloc.rsplit("@",1)[0]+"@127.0.0.1:5432",parts.path,"",""))


def execute(ops):
    stopped=False;staged=False;attempted=False
    try:
        ops.preflight()
        stopped=True;ops.stop_api()
        ops.backup()
        ops.rehearse_fresh_backup()
        staged=True;ops.stage()
        attempted=True;ops.state["liveDatabaseMigrated"]=None;ops.migrate_live()
        ops.activate()
        ops.verify()
        ops.finish("installed")
        return 0
    except Exception as error:
        failed_phase=ops.state.get("phase")
        reason=str(error) if isinstance(error,RuntimeError) else type(error).__name__
        cleanup_failed=False
        try:ops.cleanup()
        except Exception:cleanup_failed=True
        try:
            if attempted:
                ops.hold_api()
                outcome="needs_review_api_stopped"
            else:
                if staged:ops.restore_sources()
                if stopped:ops.resume_original_api()
                outcome="aborted_original_api_restored" if stopped else "failed_before_changes"
        except Exception:
            outcome="needs_operator_review"
        if cleanup_failed:
            ops.state["cleanupRequiresReview"]=True
            if not attempted:outcome="needs_operator_review"
        ops.state.update(failedPhase=failed_phase,reason=reason,migrationMayHaveCommitted=attempted)
        ops.finish(outcome)
        return 1


def require_rehearsal(previous):
    if (previous.get("status")!="passed" or previous.get("targetRevision")!=TARGET or
        previous.get("liveDatabaseMigrated") is not False or previous.get("migrationPasses")!=2 or
        not all(previous.get(k) is True for k in ("backupRestored","originalDataPreserved","catalogVerified","awgProfileSchemaVerified"))):
        raise RuntimeError("successful_awg_rehearsal_required")


def deployment(base):
    class Deploy(base.Rehearsal):
        def __init__(self):
            super().__init__()
            self.state.update(liveDatabaseMigrated=False,operation="deploy")
        def preflight(self):
            super().preflight()
            if not self.check.private_file(REHEARSAL_STATUS):raise RuntimeError("private_rehearsal_status_required")
            previous=json.loads(REHEARSAL_STATUS.read_text())
            require_rehearsal(previous)
            self.awg_before=self.check.managed_awg_report()
            if not all(self.awg_before.values()):raise RuntimeError("managed_awg_preflight_failed")
            old=Path(previous["backupPath"])
            if old.is_symlink() or old.resolve().parent!=REHEARSAL_ROOT.resolve():raise RuntimeError("invalid_rehearsal_path")
            self.candidate_folder=old/"candidate"
            result=self.check.source_report(self.candidate_folder,self.manifest["target"])
            if not result["matchesBaseline"]:raise RuntimeError("candidate_source_changed")
            self.image=previous["candidateImageId"]
            if self.inspect(self.image,"image")["Id"]!=self.image:raise RuntimeError("candidate_image_missing")
            expected={p:sha for p,sha in self.manifest["target"].items() if p.startswith(("src/","db/","admin-web/")) or p in ("package.json","package-lock.json")}
            program=self.check.runtime_program(expected).split("const pool=")[0]+"console.log(JSON.stringify(mismatches));"
            if json.loads(self.call(["docker","run","--rm","--network","none","--memory","256m",self.image,
                                      "node","--input-type=module","-e",program])):
                raise RuntimeError("candidate_image_changed")
            self.old_api=self.inspect("backend-api-1")
            if self.old_api["Config"]["Image"]!="backend-api":raise RuntimeError("api_image_tag_requires_review")
            self.old_migrate=self.inspect("backend-migrate","image")["Id"]
            self.compose=["docker","compose","--project-name","backend","--project-directory",str(self.check.LIVE),
                "--env-file",str(self.check.LIVE/".env"),"-f",str(self.check.LIVE/"compose.yaml"),
                "-f",str(self.check.LIVE/"compose.server-pro.yaml")]
            self.before=json.loads(self.call(self.compose+["config","--format","json"]))
            self.original_env=(self.check.LIVE/".env").read_bytes()
            env=self.check.env_map(self.old_api)
            self.live_url=localhost_url(env["DATABASE_URL"])
            self.changed=[p for p,sha in self.manifest["target"].items() if self.manifest["baseline"].get(p)!=sha]
            self.modes={p:stat.S_IMODE((self.check.LIVE/p).stat().st_mode) if (self.check.LIVE/p).exists() else 0o644 for p in self.changed}
            self.state["candidateImageId"]=self.image
            self.state["sourceRevision"]=TARGET

        def stop_api(self):
            self.phase("stop_api")
            self.call(["docker","stop","--time","35",self.live_api],timeout=60)
            if self.inspect(self.live_api)["State"]["Running"]:raise RuntimeError("api_did_not_stop")

        def backup(self):
            super().backup()
            self.call(["docker","image","tag",self.old_api["Image"],"abysscore-rollback028:"+self.identity+"-api"])
            self.call(["docker","image","tag",self.old_migrate,"abysscore-rollback028:"+self.identity+"-migrate"])
            base.private_write(self.folder/"source-modes.json",json.dumps(self.modes).encode())
            base.private_write(self.folder/"live-migration.env",("DATABASE_URL="+self.live_url+"\n").encode())
            base.private_write(self.folder/"deployment.json",json.dumps({"target":TARGET,"oldApiImage":self.old_api["Image"],
                "oldMigrateImage":self.old_migrate,"candidateImageId":self.image,"changedFiles":self.changed},indent=2).encode())

        def rehearse_fresh_backup(self):
            self.clone()
            self.migrations()
            self.cleanup()
            self.live_before=self.live_inventory()
            base.private_write(self.folder/"live-inventory-before.json",json.dumps(self.live_before).encode())

        def live_worker(self,code,projection=None):
            return self.call(["docker","run","--rm","-i","--name",self.name+"-worker","--label",base.LABEL+"="+self.identity,
                "--network","container:"+self.live_db,"--memory","320m","--cpus","0.5","--pids-limit","128",
                "--env-file",str(self.folder/"live-migration.env"),self.image,"node","--input-type=module","-e",code],
                input=json.dumps(projection).encode(),timeout=300)

        def live_inventory(self,projection=None):
            return json.loads(self.live_worker(base.INVENTORY,projection))

        def stage(self):
            self.phase("stage_sources")
            for name in self.changed:
                base.private_write(self.check.LIVE/name,(self.candidate_folder/name).read_bytes())
                os.chmod(self.check.LIVE/name,self.modes[name])
            if (self.check.LIVE/".env").read_bytes()!=self.original_env:raise RuntimeError("environment_file_changed")
            if json.loads(self.call(self.compose+["config","--format","json"]))!=self.before:
                raise RuntimeError("compose_configuration_changed")
            if not self.check.source_report(self.check.LIVE,self.manifest["target"])["matchesBaseline"]:
                raise RuntimeError("staged_source_mismatch")

        def migrate_live(self):
            self.phase("migrate_live")
            output=self.live_worker("await import('./src/migrate.js');console.log('MIGRATION_028_COMMITTED');")
            if output.strip()!=MARKER:raise RuntimeError("migration_commit_not_confirmed")
            self.state["liveDatabaseMigrated"]=True
            preserved=self.live_inventory(self.live_before["columns"])
            base.unchanged(self.live_before["fingerprints"],preserved["fingerprints"])
            full=self.live_inventory()
            if not base.catalog_ok(full):raise RuntimeError("live_catalog_failed")
            base.private_write(self.folder/"live-inventory-after.json",json.dumps(full).encode())

        def activate(self):
            self.phase("activate_api")
            self.call(["docker","image","tag",self.image,"backend-api"])
            self.call(["docker","image","tag",self.image,"backend-migrate"])
            self.call(self.compose+["up","-d","--no-deps","--no-build","--pull","never","--force-recreate",
                "--wait","--wait-timeout","90","api"],timeout=150)

        def verify(self):
            self.phase("verify_live_api")
            info=self.inspect("backend-api-1")
            if info["Image"]!=self.image:raise RuntimeError("wrong_api_image")
            if (self.check.LIVE/".env").read_bytes()!=self.original_env:raise RuntimeError("environment_file_changed")
            if not self.check.source_report(self.check.LIVE,self.manifest["target"])["matchesBaseline"]:
                raise RuntimeError("installed_source_mismatch")
            defaults=self.check.env_map(self.inspect(self.image,"image"))
            if not self.check.environment_matches(self.before["services"]["api"]["environment"],self.check.env_map(info),defaults):
                raise RuntimeError("runtime_environment_changed")
            if self.inspect(self.live_db)["State"]["Running"] is not True:raise RuntimeError("database_not_running")
            with urllib.request.urlopen("http://127.0.0.1:18080/health",timeout=10) as response:
                if response.status!=200 or json.load(response).get("status")!="ok":raise RuntimeError("health_failed")
            deadline=time.monotonic()+30
            while not self.check.public_ready():
                if time.monotonic()>=deadline:raise RuntimeError("public_tls_failed")
                time.sleep(1)
            awg_after=self.check.managed_awg_report()
            if awg_after!=self.awg_before or not all(awg_after.values()):raise RuntimeError("managed_awg_changed_during_update")
            self.state.update(apiHealthy=True,publicTlsReachable=True,originalDataPreserved=True,catalogVerified=True,
                awgProfileSchemaVerified=True,managedAwgUnchanged=True,customerProvisioningEnabled=False)

        def restore_sources(self):
            self.phase("restore_original_sources")
            for name in self.changed:
                if name in self.manifest["baseline"]:
                    base.private_write(self.check.LIVE/name,(self.folder/"original"/name).read_bytes())
                    os.chmod(self.check.LIVE/name,self.modes[name])
                elif (self.check.LIVE/name).exists():(self.check.LIVE/name).unlink()

        def resume_original_api(self):
            self.phase("resume_original_api")
            self.call(["docker","start",self.live_api],timeout=60)
            deadline=time.monotonic()+60
            while True:
                try:
                    with urllib.request.urlopen("http://127.0.0.1:18080/health",timeout=5) as response:
                        if response.status==200 and json.load(response).get("status")=="ok":break
                except Exception:pass
                if time.monotonic()>=deadline:raise RuntimeError("original_api_health_failed")
                time.sleep(1)

        def hold_api(self):
            self.phase("hold_api_for_review")
            self.call(self.compose+["stop","--timeout","35","api"],timeout=60)
            self.state["apiStopped"]=True

        def finish(self,status):
            self.state["status"]=status
            if status=="installed":self.state["liveDatabaseMigrated"]=True
            self.phase(status)
    return Deploy


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    mode=parser.add_mutually_exclusive_group(required=True);mode.add_argument("--apply",action="store_true");mode.add_argument("--status",action="store_true")
    args=parser.parse_args()
    if os.name!="posix" or os.geteuid()!=0:print("Run on VPS through SSH as root.");return 2
    os.umask(0o077)
    if args.status:
        print(STATUS.read_text() if STATUS.is_file() and not STATUS.is_symlink() else '{"status":"not_started"}');return 0
    import fcntl
    lock=os.open("/run/abysscore-email-install.lock",os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    try:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if STATUS.exists() or STATUS.is_symlink():print("Deployment already attempted; inspect --status.");return 2
        base=helper();base.ROOT=ROOT;base.STATUS=STATUS;base.LABEL="app.abysscore.update028"
        def stop(*_):raise RuntimeError("interrupted")
        signal.signal(signal.SIGTERM,stop)
        return execute(deployment(base)())
    finally:os.close(lock)


if __name__=="__main__":
    raise SystemExit(main())
