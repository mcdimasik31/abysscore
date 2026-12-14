#!/usr/bin/env python3
"""Install one dedicated AWG engine. API registration and customer provisioning remain disabled."""
import argparse
import base64
from datetime import datetime, timezone
import hashlib
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import signal
import stat
import tempfile
import time

NAME="abysscore-awg-managed"
IFACE="abyssawg0"
LABEL="app.abysscore.managed-awg"
ROOT=Path("/etc/abysscore/managed-awg")
STATE=Path("/root/abysscore-managed-awg-status.json")
HELPER_BLOB="3391a36a20de5c18f61706c72bf1630704f01f80"
ENDPOINT="89.127.210.211"
PORT=41113
POOL="10.77.0.0/24"

class Failure(Exception):pass

def helper():
    path=Path(__file__).with_name("test-awg-isolated-runtime.py")
    raw=path.read_bytes().replace(b"\r\n",b"\n")
    if hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()!=HELPER_BLOB:
        raise Failure("reviewed_runtime_helper_required")
    spec=importlib.util.spec_from_file_location("awg_probe",path)
    m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
    return m

def write(path,data,mode=0o600):
    path=Path(path)
    fd,tmp=tempfile.mkstemp(prefix=".managed-awg-",dir=path.parent)
    try:
        os.fchmod(fd,mode)
        with os.fdopen(fd,"wb") as stream:
            stream.write(data);stream.flush();os.fsync(stream.fileno())
        os.replace(tmp,path)
    finally:
        if os.path.exists(tmp):os.unlink(tmp)

def status(value):
    write(STATE,json.dumps(value,indent=2).encode())

def valid_state(value):
    if (value.get("container")!=NAME or value.get("interface")!=IFACE or
        not re.fullmatch(r"[a-f0-9]{32}",value.get("owner","")) or
        not re.fullmatch(r"sha256:[a-f0-9]{64}",value.get("imageId",""))):
        raise Failure("invalid_installation_state")

def guard(info,value,legacy_id):
    valid_state(value)
    if (info.get("Name")!="/"+NAME or info.get("Image")!=value["imageId"] or
        info.get("Id")==legacy_id or
        (value.get("containerId") and info.get("Id")!=value["containerId"]) or
        (info.get("Config",{}).get("Labels") or {}).get(LABEL)!=value["owner"] or
        info.get("HostConfig",{}).get("NetworkMode")!="bridge" or
        info.get("HostConfig",{}).get("Privileged")):
        raise Failure("managed_container_ownership_not_confirmed")
    bindings=info.get("HostConfig",{}).get("PortBindings") or {}
    if bindings!={str(PORT)+"/udp":[{"HostIp":ENDPOINT,"HostPort":str(PORT)}]}:
        raise Failure("unexpected_managed_port_binding")

def launch(value,binary):
    valid_state(value)
    if binary not in ("/usr/bin/amneziawg-go","/usr/local/bin/amneziawg-go"):
        raise Failure("unexpected_userspace_binary")
    return ["docker","run","-d","--pull","never","--name",NAME,"--label",LABEL+"="+value["owner"],
        "--network","bridge","--restart","unless-stopped","--init","--memory","256m",
        "--memory-swap","256m","--cpus","0.75","--pids-limit","96",
        "--env","GOMEMLIMIT=192MiB","--cap-add","NET_ADMIN","--device","/dev/net/tun",
        "--sysctl","net.ipv4.ip_forward=1","--publish",ENDPOINT+":"+str(PORT)+":"+str(PORT)+"/udp",
        "--mount","type=bind,source="+str(ROOT)+",target=/etc/abysscore-awg,readonly",
        "--health-cmd","test -f /run/abysscore-awg-ready && awg show abyssawg0 public-key >/dev/null",
        "--health-interval","10s","--health-timeout","3s","--health-start-period","20s","--health-retries","3",
        "--entrypoint","/bin/sh",value["imageId"],"/etc/abysscore-awg/entrypoint.sh",binary]

def parameters():
    return {"Jc":4,"Jmin":10,"Jmax":50,"S1":12,"S2":12,"S3":12,"S4":12,
        "H1":1,"H2":2,"H3":3,"H4":4,
        "HeaderProtectionKey":base64.b64encode(secrets.token_bytes(32)).decode(),
        "RekeyAfterTime":"100-120","RekeyTimeout":"3-7","RejectAfterTime":"150-180",
        "KeepaliveTimeout":"5-15","MaxHandshakeAttempts":"15-20","RandomTrailers":"on","DisableCookies":"on"}

def files(boot):
    profile=parameters()
    private=base64.b64encode(secrets.token_bytes(32)).decode()
    config="[Interface]\nPrivateKey = "+private+"\nListenPort = "+str(PORT)+"\n"
    config+="".join(k+" = "+str(v)+"\n" for k,v in profile.items())
    return {"entrypoint.sh":boot.encode(),"engine.conf":config.encode(),
        "profile.json":json.dumps({"version":"3.1","parameters":profile},sort_keys=True).encode()}

def content_digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def verify_files(value):
    if ROOT.is_symlink() or not ROOT.is_dir():raise Failure("managed_config_directory_changed")
    if ROOT.stat().st_uid!=0 or stat.S_IMODE(ROOT.stat().st_mode)&0o077:
        raise Failure("managed_config_directory_not_private")
    for name,digest in value["fileHashes"].items():
        if name not in ("entrypoint.sh","engine.conf","profile.json"):
            raise Failure("unexpected_managed_file")
        path=ROOT/name
        if path.is_symlink() or not path.is_file() or path.stat().st_uid!=0 or stat.S_IMODE(path.stat().st_mode)&0o077:
            raise Failure("managed_config_file_not_private")
        if content_digest(path)!=digest:raise Failure("managed_config_file_changed")

def execute(ops):
    try:
        ops.preflight()
        ops.prepare()
        ops.start()
        ops.verify()
        return ops.finish("installed")
    except Exception as error:
        reason=str(error) if re.fullmatch(r"[a-z][a-z0-9_]{2,90}",str(error)) else "installation_failed"
        if ops.started:
            try:ops.rollback()
            except Exception:return ops.finish("needs_review",reason)
        return ops.finish("failed",reason)

class Install:
    def __init__(self,m,boot):
        self.m=m;self.boot=boot;self.started=False;self.value={};self.before=None

    def preflight(self):
        if STATE.exists() or STATE.is_symlink():raise Failure("existing_installation_status_requires_review")
        if ROOT.exists() or ROOT.is_symlink():raise Failure("existing_managed_directory_requires_review")
        proof=json.loads(self.m.STATUS.read_text())
        if not all(proof.get(x) is True for x in ("isolatedRuntime","awg31ConfigurationAccepted",
            "probeContainerRemoved","legacyUnchanged","apiHealthy")) or proof.get("status")!="passed":
            raise Failure("successful_isolated_runtime_test_required")
        self.before=self.m.snapshot()
        if proof.get("imageId")!=self.before["imageId"] or proof.get("serverKeyFingerprint")!=self.before["fingerprint"]:
            raise Failure("runtime_identity_changed_since_probe")
        hints=self.m.deployment_hints()
        if hints!={"availableUdpPort":PORT,"vpnPool":POOL}:
            raise Failure("planned_port_or_pool_requires_review")
        if not self.m.api_healthy():raise Failure("api_not_healthy")
        if self.m.call(["docker","ps","-a","--filter","name=^/"+NAME+"$","--format","{{.ID}}"]).strip():
            raise Failure("managed_container_name_in_use")
        if Path("/proc/sys/net/ipv4/ip_forward").read_text().strip()!="1":
            raise Failure("host_forwarding_not_enabled")
        binary=self.m.call(["docker","exec",self.m.LEGACY,"sh","-c","command -v amneziawg-go"]).decode().strip()
        if binary not in ("/usr/bin/amneziawg-go","/usr/local/bin/amneziawg-go"):
            raise Failure("userspace_binary_requires_review")
        self.binary=binary
        self.value={"status":"running","phase":"prepared","container":NAME,"interface":IFACE,
            "owner":secrets.token_hex(16),"imageId":self.before["imageId"],
            "port":PORT,"pool":POOL,"endpoint":ENDPOINT,"createdAt":datetime.now(timezone.utc).isoformat(),
            "apiRegistered":False,"customerProvisioningEnabled":False}

    def prepare(self):
        parent=ROOT.parent
        if parent.is_symlink():raise Failure("config_parent_symlink")
        parent.mkdir(mode=0o700,parents=True,exist_ok=True)
        ROOT.mkdir(mode=0o700)
        content=files(self.boot)
        for name,data in content.items():write(ROOT/name,data)
        self.value["fileHashes"]={name:content_digest(ROOT/name) for name in content}
        status(self.value)

    def start(self):
        verify_files(self.value)
        self.started=True
        cid=self.m.call(launch(self.value,self.binary),timeout=30).decode().strip()
        if not re.fullmatch(r"[a-f0-9]{64}",cid):raise Failure("invalid_managed_container_id")
        self.value["containerId"]=cid;self.value["phase"]="starting";status(self.value)

    def verify(self):
        verify_files(self.value)
        deadline=time.monotonic()+70
        while True:
            info=self.m.inspect(NAME);guard(info,self.value,self.before["containerId"])
            if not info.get("State",{}).get("Running"):raise Failure("managed_engine_stopped")
            health=info["State"].get("Health",{}).get("Status")
            if health=="healthy":break
            if health=="unhealthy" or time.monotonic()>deadline:raise Failure("managed_engine_not_healthy")
            time.sleep(2)
        cid=info["Id"]
        def inside(args):return self.m.call(["docker","exec",cid,*args])
        key=inside(["awg","show",IFACE,"public-key"]).decode().strip()
        if not self.m.KEY.fullmatch(key):raise Failure("managed_public_key_invalid")
        if inside(["awg","show",IFACE,"listen-port"]).decode().strip()!=str(PORT):
            raise Failure("managed_listen_port_mismatch")
        if inside(["awg","show",IFACE,"peers"]).strip():
            raise Failure("unexpected_managed_peers")
        inside(["iptables","-C","FORWARD","-i",IFACE,"-o","eth0","-j","ACCEPT"])
        inside(["iptables","-t","nat","-C","POSTROUTING","-s",POOL,"-o","eth0","-j","MASQUERADE"])
        if inside(["cat","/proc/sys/net/ipv4/ip_forward"]).strip()!=b"1":
            raise Failure("managed_forwarding_disabled")
        if self.m.snapshot()!=self.before:raise Failure("legacy_state_changed_during_install")
        if not self.m.api_healthy():raise Failure("api_unhealthy_after_install")
        # Public server key is stored privately with profile metadata for the later API registration.
        self.value.update(serverPublicKey=key,serverKeyFingerprint="sha256:"+hashlib.sha256(key.encode()).hexdigest()[:20],
            legacyUnchanged=True,legacyPeerCount=self.before["peerCount"],apiHealthy=True,
            natConfigured=True,engineHealthy=True)

    def rollback(self):
        try:info=self.m.inspect(NAME)
        except Exception:
            if not self.m.call(["docker","ps","-a","--filter","name=^/"+NAME+"$","--format","{{.ID}}"]).strip():return
            raise Failure("rollback_inspection_failed")
        guard(info,self.value,self.before["containerId"])
        self.m.call(["docker","rm","-f","--volumes",info["Id"]])
        self.value["newContainerRemoved"]=True

    def finish(self,state,reason=None):
        if not self.value:return {"status":"failed_before_changes","reason":reason}
        self.value.update(status=state,phase=state)
        if reason:self.value["reason"]=reason
        status(self.value)
        return public_status(self.value)

def public_status(value):
    allowed=("status","phase","container","interface","port","pool","endpoint","serverKeyFingerprint",
        "legacyUnchanged","legacyPeerCount","apiHealthy","natConfigured","engineHealthy",
        "apiRegistered","customerProvisioningEnabled","newContainerRemoved","reason")
    return {k:value[k] for k in allowed if k in value}

BOOT_SCRIPT = "#!/bin/sh\nset -eu\nengine=\"\"\ncleanup() {\n  if [ -n \"$engine\" ]; then\n    kill -TERM \"$engine\" 2>/dev/null || true\n    wait \"$engine\" 2>/dev/null || true\n  fi\n}\ntrap cleanup EXIT\ntrap 'exit 0' TERM INT\n\"$1\" -f abyssawg0 &\nengine=\"$!\"\ncount=0\nwhile ! awg show interfaces | grep -qw abyssawg0; do\n  kill -0 \"$engine\"\n  count=$((count + 1))\n  [ \"$count\" -lt 25 ]\n  sleep 1\ndone\nawg setconf abyssawg0 /etc/abysscore-awg/engine.conf\nip address add 10.77.0.1/24 dev abyssawg0\nip link set dev abyssawg0 up\niptables -A FORWARD -i abyssawg0 -o eth0 -j ACCEPT\niptables -A FORWARD -i eth0 -o abyssawg0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\niptables -t nat -A POSTROUTING -s 10.77.0.0/24 -o eth0 -j MASQUERADE\ntouch /run/abysscore-awg-ready\nwait \"$engine\"\n"

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    mode=parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--apply",action="store_true");mode.add_argument("--status",action="store_true")
    args=parser.parse_args()
    if os.name!="posix" or os.geteuid()!=0:raise Failure("root_required")
    os.umask(0o077)
    if args.status:
        value=json.loads(STATE.read_text()) if STATE.is_file() and not STATE.is_symlink() else {"status":"not_started"}
        print(json.dumps(public_status(value),indent=2));return 0
    m=helper()
    import fcntl
    with open("/run/abysscore-managed-awg-install.lock","a") as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        signal.signal(signal.SIGHUP,signal.SIG_IGN)
        def interrupted(*unused):raise InterruptedError()
        signal.signal(signal.SIGTERM,interrupted);signal.signal(signal.SIGINT,interrupted)
        result=execute(Install(m,BOOT_SCRIPT));print(json.dumps(result,indent=2))
        return 0 if result["status"]=="installed" else 1

if __name__=="__main__":
    try:raise SystemExit(main())
    except BrokenPipeError:raise SystemExit(1)
    except Exception as error:
        reason=str(error) if isinstance(error,Failure) else "installation_preflight_failed"
        print(json.dumps({"status":"failed_before_changes","reason":reason}));raise SystemExit(1)
