#!/usr/bin/env python3
"""Install and verify a dedicated AWG agent before enabling customer provisioning."""
import argparse
import base64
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
import subprocess
import time

STATUS=Path("/root/abysscore-awg-agent-install-status.json")
BACKUPS=Path("/root/abysscore-awg-agent-install")
CODE=Path("/opt/abysscore/awg-agent")
UNIT=Path("/etc/systemd/system/abysscore-awg-agent.service")
SERVICE="abysscore-awg-agent.service"
HASHES = {"check-managed-awg-agent.py":"56204f01403d7fde07e128446228520d9b7dfc3f","register-managed-awg.py":"e8ac9defe27f03993ba4680d03a249c6b7d7d66b","install-managed-awg-lease.py":"347d587de9bc7ff11b5b08ba19e07c08108f60db","install-managed-awg.py":"42fd8b4734e5c5009b1cba0cd70e66a7f506645c","test-awg-isolated-runtime.py":"3391a36a20de5c18f61706c72bf1630704f01f80","managed-awg-agent.py":"f34305d86936560427c7ff61d40f965739d53057"}
ACTIVATION = "import pg from 'pg';import fs from 'node:fs';import {createHash} from 'node:crypto';\nimport {openAwgProfile,awgProfileHash} from './src/awg-profile.js';\nconst p=new pg.Pool({connectionString:process.env.DATABASE_URL,connectionTimeoutMillis:5000,max:1});let c;\ntry{\n const v=JSON.parse(fs.readFileSync(0,'utf8'));if(!['enable','disable','verify'].includes(v.mode))throw Error();\n c=await p.connect();await c.query(v.mode==='verify'?'BEGIN READ ONLY':'BEGIN');\n await c.query(\"SET LOCAL statement_timeout='5s'\");await c.query(\"SET LOCAL lock_timeout='5s'\");\n const q=\"SELECT n.*,s.protocol,s.enabled,s.accepting_requests,s.health,n.last_seen_at>now()-interval '2 minutes' AS fresh,NOT EXISTS(SELECT 1 FROM vpn_enrollment_requests x WHERE x.server_id=n.server_id) AND NOT EXISTS(SELECT 1 FROM vpn_managed_peers x WHERE x.server_id=n.server_id) AS empty FROM vpn_nodes n JOIN vpn_servers s ON s.id=n.server_id WHERE n.server_id=$1\"+(v.mode==='verify'?'':' FOR UPDATE OF n,s');\n const {rows:[r]}=await c.query(q,[v.serverId]);\n if(!r||r.protocol!=='AmneziaWG'||r.interface_name!=='abyssawg0'||!r.provision_enabled||r.server_public_key!==v.publicKey||\n r.token_hash!==createHash('sha256').update(v.token).digest('hex')||r.awg_profile_hash!==v.profileHash||\n r.pool_prefix!=='10.77.0'||r.endpoint_port!==41113||r.endpoint_ipv4!=='89.127.210.211'||r.dns_ipv4!=='1.0.0.1'||r.capacity!==100||\n awgProfileHash(openAwgProfile(r.awg_profile_ciphertext,r.awg_profile_hash,v.serverId))!==v.profileHash)throw Error();\n if(v.mode!=='disable'&&(!r.fresh||r.health!=='online'||r.awg_confirmed_profile_hash!==v.profileHash||r.agent_version!=='abysscore-awg-agent/1'))throw Error();\n if(v.mode==='enable'&&(r.enabled||r.accepting_requests||!r.empty))throw Error();\n if(v.mode==='verify'&&(!r.enabled||!r.accepting_requests))throw Error();\n if(v.mode!=='verify')await c.query('UPDATE vpn_servers SET enabled=$1,accepting_requests=$1 WHERE id=$2',[v.mode==='enable',v.serverId]);\n await c.query(v.mode==='verify'?'ROLLBACK':'COMMIT');console.log(JSON.stringify({enabled:v.mode!=='disable',verified:true}));\n}catch{if(c)try{await c.query('ROLLBACK')}catch{};console.error('{\"error\":\"agent_activation_failed\"}');process.exitCode=1;}\nfinally{c?.release();await p.end();}\n"

class Failure(Exception):pass

def blob(data):return hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()

def bundle():
    result={}
    for name,wanted in HASHES.items():
        path=Path(__file__).with_name(name);data=path.read_bytes().replace(b"\r\n",b"\n")
        if path.is_symlink() or blob(data)!=wanted:raise Failure("reviewed_agent_bundle_required")
        result[name]=data
    return result

def module(name,path):
    spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m

def unit_text(directory):
    if not directory.is_absolute() or any(c in str(directory) for c in (" ","\n","%")):raise Failure("invalid_agent_code_directory")
    return """[Unit]
Description=ABYSSCORE dedicated AmneziaWG agent
After=docker.service network-online.target
Requires=docker.service
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
Type=simple
User=root
ExecStart=/usr/bin/python3 -B """+str(directory)+"""/managed-awg-agent.py --serve
Restart=always
RestartSec=5
TimeoutStopSec=15
KillMode=control-group
RuntimeDirectory=abysscore-awg-agent
RuntimeDirectoryMode=0700
UMask=0077
Environment=PYTHONUNBUFFERED=1
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=read-only
ReadWritePaths=/run/abysscore-awg-agent
PrivateTmp=true
RestrictAddressFamilies=AF_UNIX AF_INET
MemoryMax=128M
TasksMax=64
CPUQuota=25%

[Install]
WantedBy=multi-user.target
"""

def execute(ops):
    try:
        ops.preflight();ops.prepare();ops.runtime_proof();ops.install();ops.start();ops.wait_idle()
        ops.enable_attempted=True;ops.enable();ops.verify()
        return ops.finish("installed")
    except Exception as error:
        reason=str(error) if re.fullmatch(r"[a-z][a-z0-9_]{2,90}",str(error)) else "agent_installation_failed"
        failures=[]
        if ops.enable_attempted:
            try:ops.disable()
            except Exception:failures.append("disable")
        # Always stop our service even if disabling the API record failed.
        if ops.unit_written:
            try:ops.stop()
            except Exception:failures.append("stop")
        try:ops.cleanup_probe()
        except Exception:failures.append("probe_cleanup")
        ops.report["failedPhase"]=ops.report.get("phase")
        if failures:ops.report["requiresReview"]=failures
        return ops.finish("needs_review" if failures else "aborted",reason)

class Install:
    def __init__(self):
        self.content=bundle();self.directory=None;self.proof=None;self.folder=None
        self.enable_attempted=False;self.unit_written=False;self.report={"status":"running","phase":"preflight"}
        self.worker=module("worker",Path(__file__).with_name("managed-awg-agent.py"))
        self.check=self.worker.helper();self.reg=self.check.helper();self.lease=self.reg.load_helper()
        self.h=self.lease.helper();self.m=self.h.helper()

    def phase(self,name):
        self.report["phase"]=name;self.h.write(STATUS,json.dumps(self.report,indent=2).encode())
        print("AWG_AGENT_INSTALL: "+name,flush=True)

    def call(self,args,timeout=30):
        result=subprocess.run(args,capture_output=True,timeout=timeout)
        if result.returncode:raise Failure("service_operation_failed")
        return result.stdout

    def preflight(self):
        if STATUS.exists() or STATUS.is_symlink() or UNIT.exists() or UNIT.is_symlink() or CODE.exists() or CODE.is_symlink():
            raise Failure("existing_agent_installation_requires_review")
        unit_state=subprocess.run(["systemctl","show",SERVICE,"--property=LoadState","--value"],capture_output=True,timeout=10)
        if unit_state.stdout.strip()!=b"not-found":raise Failure("existing_systemd_agent_requires_review")
        self.r=self.reg.Register(self.lease,resume=True);self.r.preflight()
        refreshed=self.check.execute(self.check.Check(self.reg))
        if refreshed.get("status")!="passed":raise Failure("fresh_agent_check_required")
        self.state=json.loads(self.h.STATE.read_text());self.credential=json.loads(self.reg.CREDENTIALS.read_text())
        self.original_state=self.h.STATE.read_bytes()
        self.before=self.m.snapshot();self.api_id=self.m.inspect("backend-api-1")["Id"]
        self.public_key=self.state["serverPublicKey"]
        self.report["serverId"]=self.credential["serverId"]

    def prepare(self):
        for root in (BACKUPS,CODE):
            if root.is_symlink() or root.parent.is_symlink():raise Failure("unsafe_agent_directory")
            root.mkdir(mode=0o700,parents=True,exist_ok=True)
            if root.stat().st_uid!=0 or stat.S_IMODE(root.stat().st_mode)&0o077:raise Failure("private_agent_directory_required")
        self.folder=BACKUPS/(datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")+"-"+secrets.token_hex(8))
        self.folder.mkdir(mode=0o700)
        self.directory=CODE/self.folder.name;self.directory.mkdir(mode=0o700)
        for name,data in self.content.items():self.h.write(self.directory/name,data)
        self.h.write(self.folder/"managed-state-before.json",self.original_state)
        self.h.write(self.folder/"boot-after.sh",self.lease.BOOT_SCRIPT.encode())
        self.report["backupPath"]=str(self.folder);self.phase("isolated_peer_proof")

    def runtime_proof(self):
        o=self.lease.Install.__new__(self.lease.Install)
        o.h=self.h;o.m=self.m;o.value=self.state;o.folder=self.folder
        o.nonce=secrets.token_hex(16);o.probe_name="abysscore-awg-lease-probe-"+secrets.token_hex(8)
        o.probe_id=None;o.probe_created=False;o.report={}
        command=self.m.inspect(self.h.NAME)["Config"]["Cmd"];o.binary=command[-1]
        if o.binary not in self.m.BINARIES:raise Failure("unexpected_engine_binary")
        def inside(args):
            info=self.m.inspect(o.probe_name)
            self.lease.probe_guard(info,o.probe_name,o.nonce,self.state["imageId"],o.probe_id)
            return self.m.call(["docker","exec",info["Id"],*args],timeout=10)
        def phase(name):
            self.phase(name)
            if name=="probe_expiry":
                due=str(int(self.worker.clock())+15)
                inside(["sh","-c",'printf "%s\\n" "$1" > /run/.abysscore-awg-lease && mv /run/.abysscore-awg-lease /run/abysscore-awg-lease',"lease",due])
                inside(["sh","-c",self.worker.NETWORK_POLICY])
                self.report["clientIsolationVerified"]=True
                key=base64.b64encode(secrets.token_bytes(32)).decode()
                inside(["awg","set",self.h.IFACE,"peer",key,"allowed-ips","10.77.0.2/32"])
                if self.worker.parse_peers(inside(["awg","show",self.h.IFACE,"allowed-ips"]).decode())!={key:"10.77.0.2/32"}:
                    raise Failure("isolated_peer_not_confirmed")
                inside(["awg","set",self.h.IFACE,"peer",key,"remove"])
                if inside(["awg","show",self.h.IFACE,"peers"]).strip():raise Failure("isolated_peer_not_removed")
                self.report["peerLifecycleProbePassed"]=True
        o.phase=phase;self.proof=o;o.probe();o.cleanup_probe()
        if not o.report.get("isolatedExpiryTestPassed"):raise Failure("isolated_lease_expiry_required")
        self.report["leaseExpiryProbePassed"]=True
        if self.m.snapshot()!=self.before:raise Failure("legacy_changed_during_probe")

    def cleanup_probe(self):
        if self.proof:self.proof.cleanup_probe()

    def install(self):
        self.phase("install_service")
        self.unit=unit_text(self.directory).encode();self.unit_written=True
        self.h.write(UNIT,self.unit);os.chmod(UNIT,0o644)
        self.call(["systemctl","daemon-reload"])

    def start(self):
        self.phase("start_service")
        self.call(["systemctl","enable","--now",SERVICE])

    def service_status(self):
        if UNIT.is_symlink() or UNIT.read_bytes()!=self.unit:raise Failure("agent_service_identity_changed")
        pid=int(self.call(["systemctl","show",SERVICE,"--property=MainPID","--value"]).decode().strip())
        self.call(["systemctl","is-active","--quiet",SERVICE])
        status_path=self.worker.STATUS
        if not self.lease.private(status_path):raise Failure("private_agent_status_required")
        value=json.loads(status_path.read_text())
        if (value.get("state")!="healthy" or value.get("pid")!=pid or value.get("serverId")!=self.credential["serverId"] or
            value.get("consecutive",0)<2 or not 0<=self.worker.clock()-value.get("lastSuccess",0)<60):
            raise Failure("agent_not_fresh_and_healthy")
        return value

    def wait_for(self,after=0):
        deadline=time.monotonic()+120
        while True:
            try:
                value=self.service_status()
                if value["lastSuccess"]>after:return value
            except Exception:pass
            if time.monotonic()>deadline:raise Failure("agent_health_timeout")
            time.sleep(2)

    def wait_idle(self):
        self.phase("verify_idle_cycles")
        value=self.wait_for()
        if value["presentPeers"]!=0 or value["leaseSeconds"]!=0:raise Failure("initial_agent_must_be_idle")
        self.after=value["lastSuccess"]
        self.operator_job("disabled_check")

    def operator_job(self,mode):
        if mode=="disabled_check":
            # Use the reviewed read-only check after the agent's idle heartbeat.
            program=self.check.DATABASE_CHECK;extra={"requireConfirmation":True}
        else:program=ACTIVATION;extra={"mode":mode}
        payload={"serverId":self.credential["serverId"],"token":self.credential["token"],
            "publicKey":self.public_key,"profileHash":self.credential["profileHash"],**extra}
        raw=self.m.call(["docker","exec","-i","--workdir","/app",self.api_id,"node","--input-type=module","-e",program],
            data=json.dumps(payload).encode(),timeout=20)
        result=json.loads(raw)
        if mode=="disabled_check":
            if result.get("verified") is not True or result.get("enabled") is not False or result.get("empty") is not True:
                raise Failure("idle_database_check_failed")
        elif result!={"enabled":mode!="disable","verified":True}:raise Failure("api_activation_not_confirmed")

    def enable(self):
        self.phase("enable_customer_provisioning")
        self.operator_job("enable")
        self.state.update(agentInstalled=True,agentVersion=1,customerProvisioningEnabled=True)
        self.h.status(self.state)
        self.after=self.worker.clock()

    def verify(self):
        self.phase("verify_enabled_agent")
        self.wait_for(self.after);self.operator_job("verify")
        host=self.worker.Host(self.check);view=host.snapshot()
        if host.identity["publicKey"]!=self.public_key:raise Failure("server_key_changed")
        if self.m.snapshot()!=self.before:raise Failure("legacy_changed")
        if self.m.inspect("backend-api-1")["Id"]!=self.api_id or not self.m.api_healthy():raise Failure("api_changed_or_unhealthy")
        self.report.update(serviceActive=True,heartbeatAccepted=True,planAccepted=True,serverKeyUnchanged=True,
            legacyUnchanged=True,legacyPeerCount=self.before["peerCount"],apiHealthy=True,
            enabled=True,customerProvisioningEnabled=True)

    def disable(self):
        self.operator_job("disable")
        value=json.loads(self.h.STATE.read_text())
        if value.get("apiServerId")!=self.credential["serverId"]:raise Failure("api_server_identity_changed")
        value.update(customerProvisioningEnabled=False);self.h.status(value)
        self.report["customerProvisioningEnabled"]=False

    def stop(self):
        if UNIT.is_symlink() or UNIT.read_bytes()!=self.unit:raise Failure("refusing_foreign_service")
        self.call(["systemctl","disable","--now",SERVICE],timeout=30)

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
        print(STATUS.read_text() if STATUS.is_file() and not STATUS.is_symlink() else '{"status":"not_started"}');return 0
    import fcntl
    locks=[]
    try:
        for name in ("/run/abysscore-email-install.lock","/run/abysscore-managed-awg-install.lock"):
            fd=os.open(name,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600);locks.append(fd);fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        signal.signal(signal.SIGHUP,signal.SIG_IGN)
        def stopped(*unused):raise Failure("installation_interrupted")
        signal.signal(signal.SIGTERM,stopped);signal.signal(signal.SIGINT,stopped)
        result=execute(Install());print(json.dumps(result,indent=2));return 0 if result["status"]=="installed" else 1
    finally:
        for fd in locks:os.close(fd)

if __name__=="__main__":
    try:raise SystemExit(main())
    except Exception as error:
        print(json.dumps({"status":"failed_before_changes","reason":str(error) if isinstance(error,Failure) else "agent_preflight_failed"}))
        raise SystemExit(1)
