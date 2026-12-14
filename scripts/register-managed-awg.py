#!/usr/bin/env python3
"""Register the dedicated AWG node disabled; preserve a private credential before any DB write."""
import argparse
import copy
from datetime import datetime,timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import signal
import stat
import uuid

STATUS=Path("/root/abysscore-awg-registration-status.json")
BACKUPS=Path("/root/abysscore-awg-registration")
CREDENTIALS=Path("/etc/abysscore/awg-agent/credentials.json")
HELPER_BLOB="347d587de9bc7ff11b5b08ba19e07c08108f60db"
JOB_BLOB="43dabbe0a455138c5472e8e51b6d1f1f9d5da7fd"

class Failure(Exception):pass

def load_helper():
    path=Path(__file__).with_name("install-managed-awg-lease.py")
    raw=path.read_bytes().replace(b"\r\n",b"\n")
    if hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()!=HELPER_BLOB:
        raise Failure("reviewed_watchdog_helper_required")
    spec=importlib.util.spec_from_file_location("lease",path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module

def load_job():
    data=Path(__file__).with_suffix(".mjs").read_bytes().replace(b"\r\n",b"\n")
    if hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()!=JOB_BLOB:
        raise Failure("reviewed_registration_job_required")
    return data.decode()

def bind_credential(value,state):
    return (value.get("version")==1 and value.get("managedContainerId")==state["containerId"] and
        value.get("managedImageId")==state["imageId"] and value.get("managedOwner")==state["owner"] and
        value.get("interface")=="abyssawg0" and value.get("publicKey")==state["serverPublicKey"] and
        value.get("endpoint")=="89.127.210.211" and value.get("port")==41113 and value.get("pool")=="10.77.0" and
        value.get("dns")=="1.0.0.1" and value.get("capacity")==100 and
        isinstance(value.get("serverId"),str) and re.fullmatch(r"[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}",value["serverId"]) and
        isinstance(value.get("token"),str) and re.fullmatch(r"[A-Za-z0-9_-]{43}",value["token"]))

def valid_result(result,server_id):
    return (isinstance(result,dict) and set(result)=={"serverId","created","enabled","provisionEnabled",
        "profileEncrypted","profileVerified","credentialMatches","profileHash"} and
        result["serverId"]==server_id and type(result["created"]) is bool and result["enabled"] is False and
        all(result[k] is True for k in ("provisionEnabled","profileEncrypted","profileVerified","credentialMatches")) and
        isinstance(result["profileHash"],str) and re.fullmatch(r"[a-f0-9]{64}",result["profileHash"]))

def execute(ops):
    try:
        ops.preflight();ops.prepare();ops.register();ops.verify();ops.mark_registered()
        return ops.finish("installed")
    except Exception as error:
        # Never delete a possibly committed registration or replace its persisted token.
        reason=str(error) if re.fullmatch(r"[a-z][a-z0-9_]{2,90}",str(error)) else "registration_failed"
        ops.report["failedPhase"]=ops.report.get("phase")
        return ops.finish("needs_review" if ops.attempted else "failed_before_changes",reason)

class Register:
    def __init__(self,lease,resume=False):
        self.lease=lease;self.h=lease.helper();self.m=self.h.helper();self.resume=resume
        self.report={"status":"running","phase":"preflight"};self.folder=None;self.attempted=False

    def phase(self,name):
        self.report["phase"]=name
        self.h.write(STATUS,json.dumps(self.report,indent=2).encode())
        print("AWG_REGISTER: "+name,flush=True)

    def owned(self):
        info=self.m.inspect(self.h.NAME)
        self.h.guard(info,self.state,self.legacy["containerId"]);self.h.verify_files(self.state)
        if info.get("State",{}).get("Health",{}).get("Status")!="healthy":
            raise Failure("managed_engine_not_healthy")
        return info

    def inside(self,*args):
        return self.m.call(["docker","exec",self.owned()["Id"],*args])

    def check_empty(self):
        if self.inside("awg","show",self.h.IFACE,"peers").strip():raise Failure("managed_peers_must_be_empty")
        if self.inside("cat",self.lease.LEASE).strip()!=b"0":raise Failure("idle_zero_lease_required")
        if self.inside("awg","show",self.h.IFACE,"public-key").decode().strip()!=self.state["serverPublicKey"]:
            raise Failure("managed_public_key_changed")

    def preflight(self):
        if not self.resume and (STATUS.exists() or STATUS.is_symlink() or CREDENTIALS.exists() or CREDENTIALS.is_symlink()):
            raise Failure("existing_registration_requires_resume")
        if self.resume and (not self.lease.private(STATUS) or not self.lease.private(CREDENTIALS)):
            raise Failure("private_resume_state_required")
        if not self.lease.private(self.h.STATE) or not self.lease.private(self.lease.STATUS):
            raise Failure("private_installation_proofs_required")
        proof=json.loads(self.lease.STATUS.read_text())
        if proof.get("status")!="installed" or not all(proof.get(k) is True for k in
                ("isolatedExpiryTestPassed","probeRemoved","watchdogInstalled","serverKeyUnchanged","legacyUnchanged","apiHealthy")):
            raise Failure("successful_watchdog_installation_required")
        self.state=json.loads(self.h.STATE.read_text());self.h.valid_state(self.state)
        if (self.state.get("status")!="installed" or self.state.get("watchdogVersion")!=1 or
            self.state.get("customerProvisioningEnabled") is not False or type(self.state.get("apiRegistered")) is not bool or
            (self.state.get("apiRegistered") is not False and not self.resume)):
            raise Failure("disabled_watchdog_node_required")
        self.legacy=self.m.snapshot();self.check_empty()
        if (self.h.ROOT/"entrypoint.sh").read_bytes()!=self.lease.BOOT_SCRIPT.encode():
            raise Failure("reviewed_watchdog_boot_required")
        self.original_state=self.h.STATE.read_bytes()
        self.api=self.m.inspect("backend-api-1")
        api_proof=Path("/root/abysscore-update-028-status.json")
        if not self.lease.private(api_proof):raise Failure("private_api_proof_required")
        update=json.loads(api_proof.read_text())
        if update.get("status")!="installed" or update.get("candidateImageId")!=self.api["Image"] or not self.m.api_healthy():
            raise Failure("verified_api_image_required")
        self.job=load_job()
        self.profile=json.loads((self.h.ROOT/"profile.json").read_text())
        if self.resume:
            self.credential=json.loads(CREDENTIALS.read_text())
            if not bind_credential(self.credential,self.state):raise Failure("credential_identity_mismatch")
            if self.state.get("apiRegistered") is True and self.state.get("apiServerId")!=self.credential["serverId"]:
                raise Failure("registered_server_identity_mismatch")

    def prepare(self):
        for folder in (BACKUPS,CREDENTIALS.parent):
            if folder.is_symlink() or folder.parent.is_symlink():raise Failure("unsafe_private_directory")
            folder.mkdir(mode=0o700,parents=True,exist_ok=True)
            if folder.stat().st_uid!=0 or stat.S_IMODE(folder.stat().st_mode)&0o077:
                raise Failure("private_directory_required")
        self.folder=BACKUPS/(datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")+"-"+secrets.token_hex(8))
        self.folder.mkdir(mode=0o700)
        self.h.write(self.folder/"managed-state-before.json",self.original_state)
        if not self.resume:
            self.credential={"version":1,"serverId":str(uuid.uuid4()),"token":secrets.token_urlsafe(32),
                "managedContainerId":self.state["containerId"],"managedImageId":self.state["imageId"],
                "managedOwner":self.state["owner"],"interface":self.h.IFACE,"publicKey":self.state["serverPublicKey"],
                "endpoint":"89.127.210.211","port":41113,"pool":"10.77.0","dns":"1.0.0.1","capacity":100}
            if not bind_credential(self.credential,self.state):raise Failure("generated_credential_invalid")
            self.h.write(CREDENTIALS,json.dumps(self.credential,indent=2).encode())
        if not self.lease.private(CREDENTIALS) or json.loads(CREDENTIALS.read_text())!=self.credential:
            raise Failure("private_credential_not_saved")
        # Persist both the credential entry and its directory before a possible DB commit.
        for folder in (CREDENTIALS.parent,CREDENTIALS.parent.parent):
            fd=os.open(folder,os.O_RDONLY|os.O_DIRECTORY)
            try:os.fsync(fd)
            finally:os.close(fd)
        self.report.update(backupPath=str(self.folder),serverId=self.credential["serverId"],nodeTokenStoredPrivately=True)
        self.phase("credential_prepared")

    def run_job(self,mode):
        payload={"mode":mode,"id":self.credential["serverId"],"token":self.credential["token"],
            "publicKey":self.state["serverPublicKey"],"profile":self.profile}
        raw=self.m.call(["docker","exec","-i","--workdir","/app",self.api["Id"],"node","--input-type=module","-e",self.job],
            data=json.dumps(payload).encode(),timeout=30)
        result=json.loads(raw)
        if not valid_result(result,self.credential["serverId"]):raise Failure("registration_result_invalid")
        return result

    def register(self):
        self.phase("register_disabled_node")
        self.check_empty()
        if self.h.STATE.read_bytes()!=self.original_state:raise Failure("node_state_changed_before_registration")
        self.attempted=True
        self.result=self.run_job("apply")

    def verify(self):
        self.phase("verify_registration")
        result=self.run_job("verify")
        if result["created"] or result["profileHash"]!=self.result["profileHash"]:
            raise Failure("registration_verification_mismatch")
        self.check_empty()
        if self.m.snapshot()!=self.legacy:raise Failure("legacy_changed_during_registration")
        info=self.m.inspect("backend-api-1")
        if info["Id"]!=self.api["Id"] or info["Image"]!=self.api["Image"] or not self.m.api_healthy():
            raise Failure("api_changed_or_unhealthy")
        if not self.lease.private(CREDENTIALS) or json.loads(CREDENTIALS.read_text())!=self.credential:
            raise Failure("private_credential_changed")
        self.report.update(profileEncrypted=True,profileVerified=True,serverKeyUnchanged=True,
            legacyUnchanged=True,legacyPeerCount=self.legacy["peerCount"],apiHealthy=True,watchdogHealthy=True)

    def mark_registered(self):
        self.phase("save_registration_identity")
        self.credential["profileHash"]=self.result["profileHash"]
        self.h.write(CREDENTIALS,json.dumps(self.credential,indent=2).encode())
        value=copy.deepcopy(self.state)
        value.update(apiRegistered=True,apiServerId=self.credential["serverId"],customerProvisioningEnabled=False)
        self.h.status(value)
        self.report.update(apiRegistered=True,enabled=False,customerProvisioningEnabled=False)

    def finish(self,state,reason=None):
        self.report["status"]=state
        if reason:self.report["reason"]=reason
        if self.folder:self.phase(state)
        return self.report

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    mode=parser.add_mutually_exclusive_group(required=True)
    for name in ("apply","resume","status"):mode.add_argument("--"+name,action="store_true")
    args=parser.parse_args()
    if os.name!="posix" or os.geteuid()!=0:raise Failure("run_on_vps_as_root")
    os.umask(0o077);lease=load_helper()
    if args.status:
        print(STATUS.read_text() if lease.private(STATUS) else '{"status":"not_started"}');return 0
    import fcntl
    locks=[]
    try:
        for name in ("/run/abysscore-email-install.lock","/run/abysscore-managed-awg-install.lock"):
            fd=os.open(name,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600);locks.append(fd);fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        signal.signal(signal.SIGHUP,signal.SIG_IGN)
        def stopped(*unused):raise Failure("interrupted")
        signal.signal(signal.SIGTERM,stopped);signal.signal(signal.SIGINT,stopped)
        result=execute(Register(lease,resume=args.resume));print(json.dumps(result,indent=2))
        return 0 if result["status"]=="installed" else 1
    finally:
        for fd in locks:os.close(fd)

if __name__=="__main__":
    try:raise SystemExit(main())
    except Exception as error:
        reason=str(error) if isinstance(error,Failure) else "registration_preflight_failed"
        print(json.dumps({"status":"failed_before_changes","reason":reason}));raise SystemExit(1)
