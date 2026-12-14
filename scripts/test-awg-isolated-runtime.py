#!/usr/bin/env python3
"""Isolated AWG 3.1 runtime test using the already installed image. No public ports or live-peer writes."""
import argparse
import base64
import hashlib
import json
import ipaddress
import os
from pathlib import Path
import re
import secrets
import signal
import stat
import subprocess
import tempfile
import time
import urllib.request

LEGACY = "amnezia-awg2"
INTERFACE = "abyssprobe"
LABEL = "app.abysscore.awg-runtime-probe"
STATUS = Path("/root/abysscore-awg-runtime-status.json")
EXPECTED_FINGERPRINT = "sha256:d9c61658b4aa132c053d"
KEY = re.compile(r"^[A-Za-z0-9+/]{43}=$")
IMAGE = re.compile(r"^sha256:[0-9a-f]{64}$")
BINARIES = {"/usr/bin/amneziawg-go", "/usr/local/bin/amneziawg-go"}

class Failure(Exception):
    pass

def call(args, data=None, timeout=20):
    result = subprocess.run(args,input=data,capture_output=True,timeout=timeout)
    if result.returncode:
        # CLI errors may contain config values. Never echo stdout/stderr.
        raise Failure("probe_command_failed")
    return result.stdout

def inspect(name):
    value=json.loads(call(["docker","inspect",name]))
    if len(value)!=1:raise Failure("ambiguous_container")
    return value[0]

def snapshot():
    info=inspect(LEGACY)
    if not info.get("State",{}).get("Running") or not IMAGE.fullmatch(info["Image"]):
        raise Failure("legacy_container_not_ready")
    def show(field):
        return call(["docker","exec",LEGACY,"awg","show","awg0",field]).decode().strip()
    key=show("public-key")
    if not KEY.fullmatch(key):raise Failure("legacy_public_key_invalid")
    fingerprint="sha256:"+hashlib.sha256(key.encode()).hexdigest()[:20]
    if fingerprint!=EXPECTED_FINGERPRINT:raise Failure("legacy_identity_changed")
    peers=sorted(line.strip() for line in show("allowed-ips").splitlines() if line.strip())
    payload=json.dumps({"key":key,"port":show("listen-port"),"peers":peers},sort_keys=True).encode()
    return {"containerId":info["Id"],"imageId":info["Image"],"peerCount":len(peers),
            "fingerprint":fingerprint,"configurationDigest":hashlib.sha256(payload).hexdigest()}

def api_healthy():
    try:
        with urllib.request.urlopen("http://127.0.0.1:18080/health",timeout=8) as response:
            return response.status==200 and json.load(response).get("status")=="ok"
    except Exception:return False

def probe_arguments(image,name,nonce,binary,folder):
    if (not IMAGE.fullmatch(image) or not re.fullmatch(r"abysscore-awg-probe-[0-9a-f]{16}",name)
        or not re.fullmatch(r"[0-9a-f]{32}",nonce) or binary not in BINARIES):
        raise Failure("invalid_probe_identity")
    return ["docker","run","-d","--pull","never","--name",name,"--label",LABEL+"="+nonce,
        "--network","none","--memory","128m","--memory-swap","128m","--cpus","0.5",
        "--pids-limit","64","--cap-add","NET_ADMIN","--device","/dev/net/tun",
        "--mount","type=bind,source="+str(folder)+",target=/probe,readonly",
        "--entrypoint",binary,image,"-f",INTERFACE]

def guard(info,name,nonce,image,container_id=None):
    if (info.get("Name")!="/"+name or not name.startswith("abysscore-awg-probe-")
        or info.get("Image")!=image or info.get("Id")==LEGACY
        or (container_id is not None and info.get("Id")!=container_id)
        or (info.get("Config",{}).get("Labels") or {}).get(LABEL)!=nonce
        or info.get("HostConfig",{}).get("NetworkMode")!="none"
        or info.get("HostConfig",{}).get("PortBindings")
        or info.get("HostConfig",{}).get("Privileged")):
        raise Failure("probe_ownership_not_confirmed")


def choose_pool(networks):
    parsed=[]
    for value in networks:
        try:
            network=ipaddress.ip_network(value,strict=False)
            if network.version==4 and network.prefixlen>0:parsed.append(network)
        except ValueError:continue
    for value in ("10.77.0.0/24","10.78.0.0/24","10.79.0.0/24","172.31.240.0/24","192.168.252.0/24"):
        candidate=ipaddress.ip_network(value)
        if not any(candidate.overlaps(item) for item in parsed):return value
    return None

def deployment_hints():
    try:
        networks=[]
        for prefix in ([],["docker","exec",LEGACY]):
            routes=json.loads(call(prefix+["ip","-j","-4","route","show","table","all"]))
            networks.extend(row.get("dst","") for row in routes)
        pool=choose_pool(networks)
        sockets=call(["ss","-H","-lun"]).decode()
        used=set()
        for line in sockets.splitlines():
            parts=line.split()
            if len(parts)>3:
                match=re.search(r":([0-9]+)$",parts[3])
                if match:used.add(int(match[1]))
        ports=call(["docker","ps","--format","{{.Ports}}"]).decode()
        for left,right in re.findall(r":(\d+)(?:-(\d+))?->",ports):
            a,b=int(left),int(right or left)
            if 0<a<=b<=65535:used.update(range(a,b+1))
        port=next((x for x in range(41113,41131) if x not in used),None)
        return {"availableUdpPort":port,"vpnPool":pool}
    except Exception:return {"availableUdpPort":None,"vpnPool":None}

def test_config():
    key=lambda:base64.b64encode(secrets.token_bytes(32)).decode()
    return ("[Interface]\nPrivateKey = "+key()+"\nListenPort = 41113\n"+
        "Jc = 4\nJmin = 10\nJmax = 50\nS1 = 12\nS2 = 12\nS3 = 12\nS4 = 12\n"+
        "H1 = 1\nH2 = 2\nH3 = 3\nH4 = 4\nHeaderProtectionKey = "+key()+"\n"+
        "RekeyAfterTime = 100-120\nRekeyTimeout = 3-7\nRejectAfterTime = 150-180\n"+
        "KeepaliveTimeout = 5-15\nMaxHandshakeAttempts = 15-20\nRandomTrailers = on\nDisableCookies = on\n").encode()

def save_status(value):
    fd,path=tempfile.mkstemp(prefix=".awg-runtime-status-",dir=STATUS.parent)
    try:
        os.fchmod(fd,0o600)
        with os.fdopen(fd,"w") as stream:
            json.dump(value,stream,indent=2);stream.flush();os.fsync(stream.fileno())
        os.replace(path,STATUS)
    finally:
        if os.path.exists(path):os.unlink(path)

def execute():
    before=snapshot()
    hints=deployment_hints()
    if not api_healthy():raise Failure("api_not_healthy_before_probe")
    device=Path("/dev/net/tun")
    if not device.exists() or not stat.S_ISCHR(device.stat().st_mode):
        raise Failure("host_tun_device_missing")
    binary=call(["docker","exec",LEGACY,"sh","-c","command -v amneziawg-go"]).decode().strip()
    if binary not in BINARIES:raise Failure("userspace_binary_requires_review")
    nonce=secrets.token_hex(16)
    name="abysscore-awg-probe-"+secrets.token_hex(8)
    result={"status":"running","probeContainer":name,"publishedPorts":False,"deploymentHints":hints}
    container_id=None
    started=False
    cleanup_ok=True
    with tempfile.TemporaryDirectory(prefix="abysscore-awg-probe-",dir="/root") as directory:
        folder=Path(directory);os.chmod(folder,0o700)
        config=folder/"engine.conf"
        config.write_bytes(test_config());os.chmod(config,0o600)
        try:
            save_status(result)
            started=True  # A timed-out docker run may still create a container.
            container_id=call(probe_arguments(before["imageId"],name,nonce,binary,folder)).decode().strip()
            if not re.fullmatch(r"[0-9a-f]{64}",container_id):raise Failure("invalid_probe_container_id")
            info=inspect(name);guard(info,name,nonce,before["imageId"],container_id)
            if info["Id"]==before["containerId"]:raise Failure("legacy_container_guard")
            deadline=time.monotonic()+25
            while True:
                info=inspect(name);guard(info,name,nonce,before["imageId"],container_id)
                if not info.get("State",{}).get("Running"):raise Failure("probe_engine_stopped")
                interfaces=call(["docker","exec",container_id,"awg","show","interfaces"]).decode().split()
                if interfaces==[INTERFACE]:break
                if time.monotonic()>deadline:raise Failure("probe_interface_not_ready")
                time.sleep(1)
            call(["docker","exec",container_id,"awg","setconf",INTERFACE,"/probe/engine.conf"])
            call(["docker","exec",container_id,"ip","address","add","10.254.254.1/24","dev",INTERFACE])
            call(["docker","exec",container_id,"ip","link","set","dev",INTERFACE,"up"])
            key=call(["docker","exec",container_id,"awg","show",INTERFACE,"public-key"]).decode().strip()
            port=call(["docker","exec",container_id,"awg","show",INTERFACE,"listen-port"]).decode().strip()
            peers=call(["docker","exec",container_id,"awg","show",INTERFACE,"peers"]).decode().strip()
            if not KEY.fullmatch(key) or port!="41113" or peers:raise Failure("probe_configuration_not_confirmed")
            result.update(status="passed",isolatedRuntime=True,awg31ConfigurationAccepted=True)
        except Exception as error:
            reason=str(error) if isinstance(error,Failure) else "probe_operation_failed"
            result.update(status="failed",reason=reason)
        finally:
            if started:
                try:
                    info=inspect(name)
                    guard(info,name,nonce,before["imageId"],container_id)
                    if info["Id"]==before["containerId"]:raise Failure("legacy_container_guard")
                    call(["docker","rm","-f","--volumes",info["Id"]])
                except Exception:
                    try:
                        remaining=call(["docker","ps","-a","--filter","name=^/"+name+"$","--format","{{.ID}}"]).strip()
                        cleanup_ok=not remaining
                    except Exception:
                        cleanup_ok=False
                    if not cleanup_ok:
                        result.update(status="needs_review",reason="probe_cleanup_not_confirmed")
            result["probeContainerRemoved"]=cleanup_ok
    after=snapshot()
    unchanged=before==after
    result.update(legacyUnchanged=unchanged,legacyPeerCount=after["peerCount"],apiHealthy=api_healthy(),
                  imageId=before["imageId"],serverKeyFingerprint=before["fingerprint"])
    if not unchanged:result.update(status="needs_review",reason="legacy_state_changed_during_probe")
    elif not result["apiHealthy"]:result.update(status="needs_review",reason="api_unhealthy_after_probe")
    save_status(result)
    return result

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    mode=parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--run",action="store_true")
    mode.add_argument("--status",action="store_true")
    args=parser.parse_args()
    if os.name!="posix" or os.geteuid()!=0:raise Failure("root_required")
    os.umask(0o077)
    if args.status:
        print(STATUS.read_text() if STATUS.is_file() and not STATUS.is_symlink() else '{"status":"not_started"}')
        return 0
    import fcntl
    with open("/run/abysscore-awg-runtime-probe.lock","a") as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        signal.signal(signal.SIGHUP,signal.SIG_IGN)
        def interrupted(*unused):raise InterruptedError()
        signal.signal(signal.SIGTERM,interrupted);signal.signal(signal.SIGINT,interrupted)
        result=execute();print(json.dumps(result,indent=2))
        return 0 if result["status"]=="passed" else 1

if __name__=="__main__":
    try:raise SystemExit(main())
    except Exception as error:
        # No raw subprocess errors, config values or environment in terminal output.
        reason=str(error) if isinstance(error,Failure) else "probe_preflight_failed"
        value={"status":"failed","reason":reason}
        try:save_status(value)
        except Exception:pass
        print(json.dumps(value));raise SystemExit(1)
