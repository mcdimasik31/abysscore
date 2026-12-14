#!/usr/bin/env python3
"""Install an engine-local lease watchdog on the disabled dedicated AWG node."""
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
import time

ROOT=Path("/root/abysscore-awg-lease")
STATUS=Path("/root/abysscore-awg-lease-status.json")
LABEL="app.abysscore.awg-lease-probe"
HELPER_BLOB="42fd8b4734e5c5009b1cba0cd70e66a7f506645c"
LEASE="/run/abysscore-awg-lease"
BOOT_SCRIPT = "#!/bin/sh\nset -eu\nengine=\"\"\nwatchdog=\"\"\ncleanup() {\n  trap '' TERM INT\n  for pid in \"$watchdog\" \"$engine\"; do\n    if [ -n \"$pid\" ]; then kill -KILL \"$pid\" 2>/dev/null || true; fi\n  done\n  for pid in \"$watchdog\" \"$engine\"; do\n    if [ -n \"$pid\" ]; then wait \"$pid\" 2>/dev/null || true; fi\n  done\n  rm -f /run/abysscore-awg-ready\n}\ntrap cleanup EXIT\ntrap 'exit 0' TERM INT\ncommand -v timeout >/dev/null\nrm -f /run/abysscore-awg-ready /run/abysscore-awg-lease\n\"$1\" -f abyssawg0 &\nengine=\"$!\"\ncount=0\nwhile ! timeout -s KILL 3 awg show interfaces | grep -qw abyssawg0; do\n  kill -0 \"$engine\"\n  count=$((count + 1))\n  [ \"$count\" -lt 25 ]\n  sleep 1\ndone\ntimeout -s KILL 3 awg setconf abyssawg0 /etc/abysscore-awg/engine.conf\nip address add 10.77.0.1/24 dev abyssawg0\nip link set dev abyssawg0 up\niptables -A FORWARD -i abyssawg0 -o eth0 -j ACCEPT\niptables -A FORWARD -i eth0 -o abyssawg0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\niptables -t nat -A POSTROUTING -s 10.77.0.0/24 -o eth0 -j MASQUERADE\nprintf '0\\n' > /run/abysscore-awg-lease\nguard() {\n  while kill -0 \"$engine\" 2>/dev/null; do\n    deadline=$(cat /run/abysscore-awg-lease) || return 1\n    case \"$deadline\" in\n      0) peers=$(timeout -s KILL 3 awg show abyssawg0 peers) || return 1\n         [ -z \"$peers\" ] || return 1 ;;\n      ''|*[!0-9]*|0*) return 1 ;;\n      *) [ \"${#deadline}\" -le 10 ] || return 1\n         read -r uptime unused < /proc/uptime\n         now=${uptime%.*}\n         [ \"$deadline\" -gt \"$now\" ] || return 1\n         [ \"$deadline\" -le \"$((now + 120))\" ] || return 1 ;;\n    esac\n    sleep 1\n  done\n  return 1\n}\nguard &\nwatchdog=\"$!\"\ntouch /run/abysscore-awg-ready\n# Monitor both children: a dead watchdog must never leave the engine running.\nwhile kill -0 \"$engine\" 2>/dev/null && kill -0 \"$watchdog\" 2>/dev/null; do\n  sleep 1\ndone\nexit 1\n"

class Failure(Exception):pass

def helper():
    path=Path(__file__).with_name("install-managed-awg.py")
    raw=path.read_bytes().replace(b"\r\n",b"\n")
    if hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()!=HELPER_BLOB:
        raise Failure("reviewed_installer_helper_required")
    spec=importlib.util.spec_from_file_location("managed",path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module

def private(path):
    try:
        info=path.lstat()
        return stat.S_ISREG(info.st_mode) and info.st_uid==0 and (stat.S_IMODE(info.st_mode)&0o077)==0 and not path.parent.is_symlink()
    except OSError:return False

def probe_guard(info,name,nonce,image,cid=None):
    if (not re.fullmatch(r"abysscore-awg-lease-probe-[0-9a-f]{16}",name) or
        not re.fullmatch(r"[a-f0-9]{32}",nonce) or not re.fullmatch(r"sha256:[a-f0-9]{64}",image) or
        info.get("Name")!="/"+name or info.get("Image")!=image or
        (cid is not None and info.get("Id")!=cid) or
        (info.get("Config",{}).get("Labels") or {}).get(LABEL)!=nonce or
        info.get("HostConfig",{}).get("NetworkMode")!="none" or
        info["HostConfig"].get("PortBindings") or info["HostConfig"].get("Privileged")):
        raise Failure("lease_probe_ownership_mismatch")

def execute(ops):
    try:
        ops.preflight();ops.prepare();ops.probe();ops.cleanup_probe();ops.install();ops.verify()
        return ops.finish("installed")
    except Exception as error:
        reason=str(error) if re.fullmatch(r"[a-z][a-z0-9_]{2,90}",str(error)) else "lease_installation_failed"
        report=getattr(ops,"report",None)
        if report is not None:report["failedPhase"]=report.get("phase")
        failed=False
        try:ops.cleanup_probe()
        except Exception:failed=True
        if ops.changed:
            try:ops.rollback()
            except Exception:failed=True
        return ops.finish("needs_review" if failed else "rolled_back" if ops.changed else "failed_before_changes",reason)

class Install:
    def __init__(self,managed):
        self.h=managed;self.m=managed.helper();self.changed=False;self.probe_created=False
        self.nonce=secrets.token_hex(16);self.probe_name="abysscore-awg-lease-probe-"+secrets.token_hex(8)
        self.probe_id=None;self.folder=None;self.report={"status":"running","phase":"preflight"}

    def phase(self,name):
        self.report["phase"]=name
        self.h.write(STATUS,json.dumps(self.report,indent=2).encode())
        print("AWG_LEASE: "+name,flush=True)

    def owned(self,value=None):
        value=value or self.value
        info=self.m.inspect(self.h.NAME)
        self.h.guard(info,value,self.before["containerId"])
        self.h.verify_files(value)
        return info

    def inside(self,*args,timeout=15):
        info=self.owned()
        return self.m.call(["docker","exec",info["Id"],*args],timeout=timeout)

    def empty(self):
        if self.inside("awg","show",self.h.IFACE,"peers").strip():
            raise Failure("disabled_node_must_have_no_peers")

    def preflight(self):
        if STATUS.exists() or STATUS.is_symlink():raise Failure("existing_watchdog_status_requires_review")
        if not private(self.h.STATE):raise Failure("private_node_state_required")
        self.value=json.loads(self.h.STATE.read_text());self.h.valid_state(self.value)
        if (self.value.get("status")!="installed" or self.value.get("apiRegistered") is not False or
            self.value.get("customerProvisioningEnabled") is not False or self.value.get("watchdogVersion") is not None or
            set(self.value.get("fileHashes",{}))!={"entrypoint.sh","engine.conf","profile.json"}):
            raise Failure("disabled_original_node_required")
        proof=Path("/root/abysscore-update-028-status.json")
        if not private(proof):raise Failure("installed_api_proof_required")
        data=json.loads(proof.read_text())
        if data.get("status")!="installed" or data.get("targetRevision")!="afb74466d84c79ce46b2ed55a73c36a28160d074" or not all(
            data.get(k) is True for k in ("liveDatabaseMigrated","apiHealthy","managedAwgUnchanged","awgProfileSchemaVerified")):
            raise Failure("installed_awg_api_required")
        self.before=self.m.snapshot()
        info=self.owned()
        if info.get("State",{}).get("Health",{}).get("Status")!="healthy":raise Failure("dedicated_node_not_healthy")
        self.empty()
        self.api_id=self.m.inspect("backend-api-1")["Id"]
        code="""import pg from 'pg';const p=new pg.Pool({connectionString:process.env.DATABASE_URL,connectionTimeoutMillis:5000,max:1});try{const c=await p.connect();try{await c.query('BEGIN READ ONLY');await c.query("SET LOCAL statement_timeout='5s'");const {rows:[r]}=await c.query("SELECT (SELECT count(*) FROM vpn_nodes)::int AS nodes,(SELECT count(*)=3 FROM information_schema.columns WHERE table_schema='public' AND table_name='vpn_nodes' AND column_name IN ('awg_profile_ciphertext','awg_profile_hash','awg_confirmed_profile_hash')) AS schema");await c.query('ROLLBACK');console.log(JSON.stringify(r));}finally{c.release();}}catch{process.exitCode=1}finally{await p.end()}"""
        if json.loads(self.m.call(["docker","exec",self.api_id,"node","--input-type=module","-e",code]))!={"nodes":0,"schema":True}:
            raise Failure("empty_api_catalog_and_schema028_required")
        if not self.m.api_healthy():raise Failure("api_unhealthy")
        command=info["Config"].get("Cmd") or []
        self.binary=command[-1] if command else ""
        if self.binary not in self.m.BINARIES:raise Failure("unexpected_engine_binary")
        self.old_state=self.h.STATE.read_bytes()
        self.old_boot=(self.h.ROOT/"entrypoint.sh").read_bytes()
        if self.old_boot!=self.h.BOOT_SCRIPT.encode():raise Failure("original_boot_script_required")

    def prepare(self):
        if ROOT.is_symlink():raise Failure("unsafe_backup_root")
        ROOT.mkdir(mode=0o700,exist_ok=True)
        if ROOT.stat().st_uid!=0 or stat.S_IMODE(ROOT.stat().st_mode)&0o077:raise Failure("private_backup_directory_required")
        self.folder=ROOT/(datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")+"-"+self.nonce)
        self.folder.mkdir(mode=0o700)
        for name,data in {"state-before.json":self.old_state,"boot-before.sh":self.old_boot,"boot-after.sh":BOOT_SCRIPT.encode()}.items():
            self.h.write(self.folder/name,data)
        self.report["backupPath"]=str(self.folder);self.phase("probe_start")

    def probe(self):
        args=["docker","run","-d","--pull","never","--name",self.probe_name,"--label",LABEL+"="+self.nonce,
            "--network","none","--restart","no","--init","--memory","256m","--memory-swap","256m","--cpus","0.5",
            "--pids-limit","96","--env","GOMEMLIMIT=192MiB","--cap-add","NET_ADMIN","--device","/dev/net/tun",
            "--sysctl","net.ipv4.ip_forward=1","--no-healthcheck",
            "--mount","type=bind,source="+str(self.h.ROOT)+",target=/etc/abysscore-awg,readonly",
            "--mount","type=bind,source="+str(self.folder/"boot-after.sh")+",target=/probe-boot.sh,readonly",
            "--entrypoint","/bin/sh",self.value["imageId"],"/probe-boot.sh",self.binary]
        self.probe_created=True
        cid=self.m.call(args,timeout=30).decode().strip()
        if not re.fullmatch(r"[0-9a-f]{64}",cid):raise Failure("invalid_probe_id")
        self.probe_id=cid
        deadline=time.monotonic()+45
        while True:
            info=self.m.inspect(self.probe_name);probe_guard(info,self.probe_name,self.nonce,self.value["imageId"],cid)
            if not info.get("State",{}).get("Running"):raise Failure("lease_probe_start_failed")
            try:
                self.m.call(["docker","exec",cid,"test","-f","/run/abysscore-awg-ready"])
                break
            except Exception:
                if time.monotonic()>deadline:raise Failure("lease_probe_not_ready")
                time.sleep(1)
        if self.m.call(["docker","exec",cid,"awg","show",self.h.IFACE,"public-key"]).decode().strip()!=self.value["serverPublicKey"]:
            raise Failure("probe_key_mismatch")
        self.phase("probe_expiry")
        due=str(int(time.clock_gettime(time.CLOCK_BOOTTIME))+2)
        self.m.call(["docker","exec",cid,"sh","-c",'printf "%s\\n" "$1" > /run/.abysscore-awg-lease && mv /run/.abysscore-awg-lease '+LEASE,"lease",due])
        deadline=time.monotonic()+15
        while True:
            info=self.m.inspect(self.probe_name);probe_guard(info,self.probe_name,self.nonce,self.value["imageId"],cid)
            if not info["State"]["Running"]:
                if info["State"].get("ExitCode")==0:raise Failure("probe_did_not_fail_closed")
                break
            if time.monotonic()>deadline:raise Failure("engine_did_not_stop_after_lease")
            time.sleep(1)
        self.report["isolatedExpiryTestPassed"]=True

    def cleanup_probe(self):
        if not self.probe_created:return
        found=self.m.call(["docker","ps","-aq","--filter","name=^/"+self.probe_name+"$"]).strip()
        if found:
            info=self.m.inspect(self.probe_name)
            probe_guard(info,self.probe_name,self.nonce,self.value["imageId"],self.probe_id)
            self.m.call(["docker","rm","-f",info["Id"]],timeout=20)
        self.probe_created=False;self.report["probeRemoved"]=True

    def install(self):
        self.phase("install_watchdog")
        self.empty()
        if self.m.snapshot()!=self.before:raise Failure("legacy_changed_before_install")
        if self.h.STATE.read_bytes()!=self.old_state:raise Failure("node_state_changed_before_install")
        self.next_value=copy.deepcopy(self.value)
        self.next_value["fileHashes"]["entrypoint.sh"]=hashlib.sha256(BOOT_SCRIPT.encode()).hexdigest()
        self.next_value["watchdogVersion"]=1
        self.changed=True
        self.h.write(self.h.ROOT/"entrypoint.sh",BOOT_SCRIPT.encode())
        self.h.status(self.next_value)
        info=self.owned(self.next_value)
        self.m.call(["docker","restart","--time","5",info["Id"]],timeout=30)
        self.value=self.next_value

    def wait_ready(self):
        deadline=time.monotonic()+65
        while True:
            info=self.owned()
            if not info["State"].get("Running"):raise Failure("dedicated_engine_stopped")
            if info["State"].get("Health",{}).get("Status")=="healthy":break
            if time.monotonic()>deadline:raise Failure("dedicated_engine_not_healthy")
            time.sleep(2)

    def unchanged(self):
        self.empty()
        if self.inside("awg","show",self.h.IFACE,"public-key").decode().strip()!=self.value["serverPublicKey"]:
            raise Failure("dedicated_public_key_changed")
        if self.m.snapshot()!=self.before:raise Failure("legacy_changed")
        if self.m.inspect("backend-api-1")["Id"]!=self.api_id or not self.m.api_healthy():
            raise Failure("api_changed_or_unhealthy")

    def verify(self):
        self.phase("verify_watchdog")
        self.wait_ready();self.unchanged()
        if self.inside("cat",LEASE).strip()!=b"0":raise Failure("initial_lease_must_be_zero")
        self.report.update(watchdogInstalled=True,watchdogVersion=1,engineHealthy=True,serverKeyUnchanged=True,
            legacyUnchanged=True,legacyPeerCount=self.before["peerCount"],apiHealthy=True,customerProvisioningEnabled=False)

    def rollback(self):
        self.phase("restore_original_boot")
        info=self.m.inspect(self.h.NAME);self.h.guard(info,self.value,self.before["containerId"])
        self.h.write(self.h.ROOT/"entrypoint.sh",self.old_boot);self.h.write(self.h.STATE,self.old_state)
        self.value=json.loads(self.old_state)
        self.m.call(["docker","restart","--time","5",info["Id"]],timeout=30)
        self.wait_ready();self.unchanged();self.report["originalBootRestored"]=True

    def finish(self,state,reason=None):
        self.report["status"]=state
        if reason:self.report["reason"]=reason
        if self.folder:self.phase(state)
        return self.report

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    mode=parser.add_mutually_exclusive_group(required=True);mode.add_argument("--apply",action="store_true");mode.add_argument("--status",action="store_true")
    args=parser.parse_args()
    if os.name!="posix" or os.geteuid()!=0:raise Failure("run_on_vps_as_root")
    os.umask(0o077)
    if args.status:
        print(STATUS.read_text() if private(STATUS) else '{"status":"not_started"}');return 0
    import fcntl
    locks=[]
    try:
        for name in ("/run/abysscore-email-install.lock","/run/abysscore-managed-awg-install.lock"):
            fd=os.open(name,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600);locks.append(fd)
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        signal.signal(signal.SIGHUP,signal.SIG_IGN)
        def stopped(*unused):raise Failure("interrupted")
        signal.signal(signal.SIGTERM,stopped);signal.signal(signal.SIGINT,stopped)
        result=execute(Install(helper()));print(json.dumps(result,indent=2))
        return 0 if result["status"]=="installed" else 1
    finally:
        for fd in locks:os.close(fd)

if __name__=="__main__":
    try:raise SystemExit(main())
    except Exception as error:
        reason=str(error) if isinstance(error,Failure) else "watchdog_preflight_failed"
        print(json.dumps({"status":"failed_before_changes","reason":reason}));raise SystemExit(1)
