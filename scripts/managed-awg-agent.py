#!/usr/bin/env python3
"""Dedicated AWG agent: fresh API plans, owned peers only, short engine-local lease."""
import argparse
import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import signal
import time

CHECK_BLOB="56204f01403d7fde07e128446228520d9b7dfc3f"
RUNTIME=Path("/run/abysscore-awg-agent")
STATUS=RUNTIME/"status.json"
UUID=re.compile(r"^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$")

NETWORK_POLICY = "set -eu\niptables -C INPUT -i abyssawg0 -j DROP 2>/dev/null || iptables -I INPUT 1 -i abyssawg0 -j DROP\niptables -C FORWARD -i abyssawg0 ! -o eth0 -j DROP 2>/dev/null || iptables -I FORWARD 1 -i abyssawg0 ! -o eth0 -j DROP\nfor network in 0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.168.0.0/16 224.0.0.0/4 240.0.0.0/4; do\n  iptables -C FORWARD -i abyssawg0 -d \"$network\" -j DROP 2>/dev/null || iptables -I FORWARD 1 -i abyssawg0 -d \"$network\" -j DROP\ndone\n"

class Failure(Exception):pass

def helper():
    path=Path(__file__).with_name("check-managed-awg-agent.py")
    raw=path.read_bytes().replace(b"\r\n",b"\n")
    if hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()!=CHECK_BLOB:
        raise Failure("reviewed_agent_check_required")
    spec=importlib.util.spec_from_file_location("check",path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module

def clock():return time.clock_gettime(time.CLOCK_BOOTTIME)

def public_key(value):
    try:
        raw=base64.b64decode(value,validate=True)
        return isinstance(value,str) and len(raw)==32 and any(raw) and base64.b64encode(raw).decode()==value
    except Exception:return False

def validate_plan(value,digest,capacity):
    if (not isinstance(value,dict) or set(value)!={"mode","profileHash","leaseSeconds","pool","peers"} or
        value["mode"]!="amneziawg31_provision_v1" or value["profileHash"]!=digest or
        type(value["leaseSeconds"]) is not int or not 1<=value["leaseSeconds"]<=120 or value["pool"]!="10.77.0" or
        not isinstance(value["peers"],list) or len(value["peers"])>253):
        raise Failure("invalid_agent_plan")
    ids=set();keys=set();addresses=set()
    for peer in value["peers"]:
        if (not isinstance(peer,dict) or set(peer)!={"id","publicKey","address","desired"} or
            not isinstance(peer["id"],str) or not UUID.fullmatch(peer["id"]) or not public_key(peer["publicKey"]) or
            peer["desired"] not in ("present","absent") or not isinstance(peer["address"],str)):
            raise Failure("invalid_agent_peer")
        address=re.fullmatch(r"10\.77\.0\.([1-9][0-9]{0,2})/32",peer["address"])
        if not address or not 2<=int(address[1])<=capacity+1:raise Failure("invalid_agent_address")
        if peer["id"] in ids or peer["publicKey"] in keys or peer["address"] in addresses:
            raise Failure("duplicate_agent_peer")
        ids.add(peer["id"]);keys.add(peer["publicKey"]);addresses.add(peer["address"])
    return value

def parse_peers(text,capacity=100):
    if len(text)>65536:raise Failure("peer_inventory_too_large")
    result={};addresses=set()
    for line in text.splitlines():
        if not line.strip():continue
        parts=line.split()
        if len(parts)!=2 or not public_key(parts[0]) or parts[0] in result:raise Failure("invalid_live_peer")
        match=re.fullmatch(r"10\.77\.0\.([1-9][0-9]{0,2})/32",parts[1])
        if not match or not 2<=int(match[1])<=capacity+1 or parts[1] in addresses:
            raise Failure("invalid_live_address")
        result[parts[0]]=parts[1];addresses.add(parts[1])
    return result

def lease_number(raw):
    if not re.fullmatch(rb"(0|[1-9][0-9]{0,9})\n?",raw):raise Failure("invalid_local_lease")
    return int(raw)

def cycle(host,api,now=clock):
    started=int(now());view=host.snapshot();identity=host.identity
    if view["lease"]==0 and view["peers"]:raise Failure("peers_without_lease")
    response=api("heartbeat",{**identity,"healthy":True,"version":"abysscore-awg-agent/1","peerCount":len(view["peers"])})
    if (not isinstance(response,dict) or response.get("health")!="online" or
        response.get("mode")!="observe_only" or type(response.get("reserved")) is not int or response["reserved"]<0):
        raise Failure("heartbeat_rejected")
    plan=validate_plan(api("plan",identity),identity["profileHash"],host.capacity)
    owned={p["publicKey"]:p["address"] for p in plan["peers"]}
    desired={p["publicKey"]:p["address"] for p in plan["peers"] if p["desired"]=="present"}
    if any(key not in owned or owned[key]!=address for key,address in view["peers"].items()):
        raise Failure("unowned_live_peer")
    deadline=started+plan["leaseSeconds"]
    if view["lease"] and not int(now())<view["lease"]<=int(now())+120:
        raise Failure("expired_local_lease")
    pending=min(deadline,int(now())+15,view["lease"] if view["lease"] else deadline)
    if pending<=int(now()):raise Failure("cycle_deadline_elapsed")
    host.prepare_policy(view["generation"])
    if int(now())>=pending:raise Failure("pending_lease_elapsed")
    host.set_lease(pending,view["generation"])
    host.apply(desired,view["peers"],view["generation"])
    actual=host.snapshot()
    if actual["generation"]!=view["generation"] or actual["peers"]!=desired or actual["lease"]!=pending:
        raise Failure("peer_confirmation_failed")
    if int(now())>=pending:raise Failure("pending_lease_elapsed")
    results=[{"id":p["id"],"state":p["desired"]} for p in plan["peers"]]
    acknowledged=api("ack",{**identity,"results":results})
    if (not isinstance(acknowledged,dict) or set(acknowledged)!={"accepted"} or
        type(acknowledged["accepted"]) is not int or acknowledged["accepted"]!=len(results)):
        raise Failure("peer_acknowledgment_rejected")
    actual=host.snapshot()
    if (actual["generation"]!=view["generation"] or actual["peers"]!=desired or actual["lease"]!=pending or
        int(now())>=pending or int(now())>=deadline):
        raise Failure("acknowledged_state_changed")
    host.set_lease(deadline if desired else 0,view["generation"])
    final=host.snapshot()
    if final["generation"]!=view["generation"] or final["peers"]!=desired:
        raise Failure("final_state_changed")
    return {"presentPeers":len(desired),"plannedPeers":len(results),"leaseSeconds":max(0,deadline-int(now())) if desired else 0}

class Host:
    def __init__(self,check):
        self.check=check;self.reg=check.helper();self.lease=self.reg.load_helper()
        self.h=self.lease.helper();self.m=self.h.helper()
        self.legacy_id=self.m.inspect(self.m.LEGACY)["Id"]

    def load(self):
        if not self.lease.private(self.h.STATE) or not self.lease.private(self.reg.CREDENTIALS):
            raise Failure("private_agent_identity_required")
        self.state=json.loads(self.h.STATE.read_text());self.h.valid_state(self.state)
        self.credential=json.loads(self.reg.CREDENTIALS.read_text())
        if (self.state.get("status")!="installed" or self.state.get("apiRegistered") is not True or self.state.get("watchdogVersion")!=1 or
            self.state.get("apiServerId")!=self.credential.get("serverId") or not self.reg.bind_credential(self.credential,self.state)):
            raise Failure("agent_identity_mismatch")
        if set(self.state.get("fileHashes",{}))!={"entrypoint.sh","engine.conf","profile.json"}:
            raise Failure("complete_engine_identity_required")
        self.h.verify_files(self.state)
        if (self.h.ROOT/"entrypoint.sh").read_bytes()!=self.lease.BOOT_SCRIPT.encode():
            raise Failure("reviewed_watchdog_required")
        profile=json.loads((self.h.ROOT/"profile.json").read_text())
        digest=self.check.profile_hash(profile)
        if self.credential.get("profileHash")!=digest:raise Failure("profile_hash_mismatch")
        self.profile=profile;self.capacity=self.credential["capacity"]
        self.identity={"interfaceName":self.h.IFACE,"publicKey":self.state["serverPublicKey"],"profileHash":digest}

    def info(self):
        info=self.m.inspect(self.h.NAME);self.h.guard(info,self.state,self.legacy_id)
        if not info.get("State",{}).get("Running") or info["State"].get("Health",{}).get("Status")!="healthy":
            raise Failure("managed_engine_not_ready")
        generation=(info["Id"],info["State"]["StartedAt"],info.get("RestartCount",0))
        return info,generation

    def inside(self,args,generation=None,data=None):
        info,current=self.info()
        if generation is not None and current!=generation:raise Failure("engine_generation_changed")
        return self.m.call(["docker","exec",*(["-i"] if data is not None else []),info["Id"],*args],data=data,timeout=8)

    def snapshot(self):
        self.load();info,generation=self.info()
        if self.inside(["awg","show",self.h.IFACE,"public-key"],generation).decode().strip()!=self.identity["publicKey"]:
            raise Failure("server_public_key_changed")
        if self.inside(["awg","show",self.h.IFACE,"listen-port"],generation).strip()!=b"41113":
            raise Failure("server_listen_port_changed")
        raw=self.inside(["awg","showconf",self.h.IFACE],generation).decode().split("[Peer]",1)[0]
        if self.check.engine_mismatches(self.profile,raw):raise Failure("engine_profile_changed")
        peers=parse_peers(self.inside(["awg","show",self.h.IFACE,"allowed-ips"],generation).decode(),self.capacity)
        lease=lease_number(self.inside(["cat",self.lease.LEASE],generation))
        if self.info()[1]!=generation:raise Failure("engine_generation_changed")
        return {"generation":generation,"peers":peers,"lease":lease}

    def set_lease(self,deadline,generation):
        if type(deadline) is not int or deadline<0 or deadline>int(clock())+120:raise Failure("invalid_lease_deadline")
        self.inside(["sh","-c",'printf "%s\\n" "$1" > /run/.abysscore-awg-lease && mv /run/.abysscore-awg-lease /run/abysscore-awg-lease',
            "lease",str(deadline)],generation)

    def prepare_policy(self,generation):
        self.inside(["sh","-c",NETWORK_POLICY],generation)

    def apply(self,desired,observed,generation):
        args=["awg","set",self.h.IFACE]
        for key in sorted(set(observed)-set(desired)):args+=["peer",key,"remove"]
        for key,address in sorted(desired.items()):
            if observed.get(key)!=address:args+=["peer",key,"allowed-ips",address]
        if len(args)>3:self.inside(args,generation)

    def emergency(self):
        # Trust the container identity before touching even the lease file.
        self.load();_,generation=self.info()
        self.set_lease(max(1,int(clock())-1),generation)

    def request(self,route,body):return self.check.post(route,body,self.credential["token"])

def serve(host,check):
    stopping=False;successes=0;consecutive=0
    def stopped(*unused):
        nonlocal stopping
        stopping=True;raise Failure("agent_stopping")
    signal.signal(signal.SIGTERM,stopped);signal.signal(signal.SIGINT,stopped)
    try:
        while not stopping:
            try:
                result=cycle(host,host.request);successes+=1;consecutive+=1
                state={"state":"healthy","pid":os.getpid(),"serverId":host.credential["serverId"],"successes":successes,
                    "consecutive":consecutive,"lastSuccess":clock(),**result}
                delay=20
            except Exception:
                consecutive=0
                try:host.emergency()
                except Exception:pass  # Existing engine-local lease still expires if Docker is unavailable.
                state={"state":"failed","pid":os.getpid(),"successes":successes,"consecutive":0,"reason":"agent_cycle_failed"}
                delay=5
            try:host.h.write(STATUS,json.dumps(state).encode())
            except Exception:
                try:host.emergency()
                except Exception:pass
                raise Failure("agent_status_write_failed") from None
            if not stopping:time.sleep(delay)
    finally:
        try:host.emergency()
        except Exception:pass

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument("--serve",action="store_true",required=True);parser.parse_args()
    if os.name!="posix" or os.geteuid()!=0:raise Failure("run_as_root")
    os.umask(0o077);os.environ["DOCKER_HOST"]="unix:///var/run/docker.sock";os.environ.pop("DOCKER_CONTEXT",None)
    import fcntl
    RUNTIME.mkdir(mode=0o700,parents=True,exist_ok=True)
    fd=os.open(RUNTIME/"agent.lock",os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB);check=helper();serve(Host(check),check)
    finally:os.close(fd)

if __name__=="__main__":
    try:main()
    except Exception:print('{"state":"failed","reason":"agent_stopped"}',flush=True);raise SystemExit(1)
