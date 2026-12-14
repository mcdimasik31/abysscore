#!/usr/bin/env python3
"""Check the registered disabled AWG node against its engine and live agent API. Never changes peers."""
import argparse
from datetime import datetime,timezone
import hashlib
import hmac
import importlib.util
import json
import os
from pathlib import Path
import re
import signal
import urllib.request

STATUS=Path("/root/abysscore-awg-agent-check-status.json")
HELPER_BLOB="e8ac9defe27f03993ba4680d03a249c6b7d7d66b"
FIELDS=["Jc","Jmin","Jmax","S1","S2","S3","S4","H1","H2","H3","H4","HeaderProtectionKey","RekeyAfterTime","RekeyTimeout","RejectAfterTime","KeepaliveTimeout","MaxHandshakeAttempts","RandomTrailers","DisableCookies"]
DATABASE_CHECK = "import pg from 'pg';import fs from 'node:fs';import {createHash} from 'node:crypto';\nimport {openAwgProfile,awgProfileHash} from './src/awg-profile.js';\nconst p=new pg.Pool({connectionString:process.env.DATABASE_URL,connectionTimeoutMillis:5000,max:1});\nlet c;\ntry{\n const v=JSON.parse(fs.readFileSync(0,'utf8'));c=await p.connect();\n await c.query('BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY');await c.query(\"SET LOCAL statement_timeout='5s'\");\n const {rows:[r]}=await c.query(\"SELECT n.*,s.protocol,s.enabled,s.accepting_requests,s.health,n.last_seen_at>now()-interval '2 minutes' AS fresh,(NOT EXISTS(SELECT 1 FROM vpn_enrollment_requests x WHERE x.server_id=n.server_id) AND NOT EXISTS(SELECT 1 FROM vpn_address_reservations x WHERE x.server_id=n.server_id) AND NOT EXISTS(SELECT 1 FROM vpn_managed_peers x WHERE x.server_id=n.server_id)) AS empty FROM vpn_nodes n JOIN vpn_servers s ON s.id=n.server_id WHERE n.server_id=$1\",[v.serverId]);\n if(!r||r.enabled!==false||r.accepting_requests!==false||!r.empty||!r.provision_enabled||r.protocol!=='AmneziaWG'||\n r.interface_name!=='abyssawg0'||r.server_public_key!==v.publicKey||r.token_hash!==createHash('sha256').update(v.token).digest('hex')||\n r.pool_prefix!=='10.77.0'||r.endpoint_ipv4!=='89.127.210.211'||r.endpoint_port!==41113||r.dns_ipv4!=='1.0.0.1'||r.capacity!==100||\n r.awg_profile_hash!==v.profileHash||awgProfileHash(openAwgProfile(r.awg_profile_ciphertext,r.awg_profile_hash,v.serverId))!==v.profileHash)throw Error();\n const confirmed=r.awg_confirmed_profile_hash===v.profileHash&&r.health==='online'&&r.fresh===true;\n if(v.requireConfirmation&&!confirmed)throw Error();\n await c.query('ROLLBACK');console.log(JSON.stringify({verified:true,enabled:false,empty:true,confirmed}));\n}catch{console.error('{\"error\":\"private_node_check_failed\"}');process.exitCode=1;}\nfinally{c?.release();await p.end();}\n"

class Failure(Exception):pass

def helper():
    path=Path(__file__).with_name("register-managed-awg.py");raw=path.read_bytes().replace(b"\r\n",b"\n")
    if hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()!=HELPER_BLOB:
        raise Failure("reviewed_registration_helper_required")
    spec=importlib.util.spec_from_file_location("registration",path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module

def profile_hash(profile):
    if not isinstance(profile,dict) or set(profile)!={"version","parameters"} or profile["version"]!="3.1":
        raise Failure("invalid_private_profile")
    p=profile["parameters"]
    if not isinstance(p,dict) or set(p)!=set(FIELDS):raise Failure("invalid_private_profile")
    value={"version":"3.1","parameters":{k:p[k] for k in FIELDS}}
    return hashlib.sha256(json.dumps(value,separators=(",",":"),ensure_ascii=False).encode()).hexdigest()

def engine_mismatches(profile,text):
    if len(text)>16384:return ["format"]
    values={};section=None
    for line in text.splitlines():
        line=line.strip()
        if not line or line.startswith("#"):continue
        if line.startswith("["):
            if line!="[Interface]" or section is not None:return ["Peer" if line=="[Peer]" else "format"]
            section="interface";continue
        if section!="interface" or "=" not in line:return ["format"]
        name,value=(x.strip() for x in line.split("=",1))
        if name=="PrivateKey":continue  # Never retain or report it.
        if name in FIELDS or name=="ListenPort":
            if name in values:return ["format"]
            values[name]=value
        elif name!="FwMark" or value not in ("0","0x0"):return ["format"]
    mismatches=[]
    if values.get("ListenPort")!="41113":mismatches.append("ListenPort")
    for name,wanted in profile["parameters"].items():
        actual=values.get(name)
        try:
            if type(wanted) is int:good=actual is not None and int(actual,16 if actual.startswith("0x") else 10)==wanted
            elif name in ("RandomTrailers","DisableCookies"):
                good=actual is not None and actual.lower() in (("on","true","1") if wanted=="on" else ("off","false","0"))
            elif name=="HeaderProtectionKey":good=actual is not None and hmac.compare_digest(actual,str(wanted))
            else:good=actual is not None and re.sub(r"\s+","",actual)==wanted
        except (ValueError,TypeError):good=False
        if not good:mismatches.append(name)
    return sorted(mismatches)

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*unused,**kwargs):raise Failure("agent_api_redirect_refused")

def post(route,body,token):
    if route not in ("heartbeat","plan","ack") or not re.fullmatch(r"[A-Za-z0-9_-]{43}",token):
        raise Failure("invalid_agent_request")
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
    request=urllib.request.Request("http://127.0.0.1:18080/v1/agent/"+route,
        data=json.dumps(body).encode(),headers={"Content-Type":"application/json","Authorization":"Node "+token},method="POST")
    try:
        with opener.open(request,timeout=8) as response:
            if response.status!=200:raise Failure("agent_api_rejected")
            raw=response.read(32769)
            if len(raw)>32768:raise Failure("agent_api_response_too_large")
            result=json.loads(raw)
            if not isinstance(result,dict):raise Failure("invalid_agent_response")
            return result
    except Failure:raise
    except Exception:raise Failure("agent_api_request_failed") from None

def validate_plan(plan,digest):
    return (isinstance(plan,dict) and set(plan)=={"mode","profileHash","leaseSeconds","pool","peers"} and
        plan["mode"]=="amneziawg31_provision_v1" and plan["profileHash"]==digest and
        type(plan["leaseSeconds"]) is int and 1<=plan["leaseSeconds"]<=120 and
        plan["pool"]=="10.77.0" and plan["peers"]==[])

def execute(ops):
    try:
        ops.preflight();ops.attest_engine();ops.check_database(False)
        ops.heartbeat();ops.plan();ops.ack();ops.check_database(True);ops.verify_unchanged()
        return ops.finish("passed")
    except Exception as error:
        reason=str(error) if re.fullmatch(r"[a-z][a-z0-9_]{2,90}",str(error)) else "agent_check_failed"
        ops.report["failedPhase"]=ops.report.get("phase")
        return ops.finish("failed",reason)

class Check:
    def __init__(self,reg):
        self.reg=reg;self.lease=reg.load_helper();self.h=self.lease.helper()
        self.report={"status":"running","phase":"preflight","checkedAt":datetime.now(timezone.utc).isoformat()}
    def phase(self,name):
        self.report["phase"]=name;self.h.write(STATUS,json.dumps(self.report,indent=2).encode())
        print("AWG_AGENT_CHECK: "+name,flush=True)
    def preflight(self):
        self.phase("preflight")
        if not self.lease.private(self.reg.STATUS):raise Failure("private_registration_proof_required")
        proof=json.loads(self.reg.STATUS.read_text())
        if proof.get("status")!="installed" or proof.get("apiRegistered") is not True:
            raise Failure("registered_node_required")
        self.r=self.reg.Register(self.lease,resume=True);self.r.preflight()
        self.credential=self.r.credential;self.digest=profile_hash(self.r.profile)
        if self.credential.get("profileHash")!=self.digest:raise Failure("private_profile_hash_mismatch")
        self.identity={"interfaceName":"abyssawg0","publicKey":self.r.state["serverPublicKey"],"profileHash":self.digest}
        self.report["serverId"]=self.credential["serverId"]
    def attest_engine(self):
        self.phase("attest_engine")
        raw=self.r.inside("awg","showconf","abyssawg0").decode()
        mismatches=engine_mismatches(self.r.profile,raw)
        if mismatches:
            self.report["mismatchFields"]=mismatches
            raise Failure("engine_profile_mismatch")
        self.report["engineProfileMatches"]=True
    def check_database(self,confirmed):
        self.phase("verify_confirmed_node" if confirmed else "verify_disabled_node")
        payload={"serverId":self.credential["serverId"],"token":self.credential["token"],
            "publicKey":self.identity["publicKey"],"profileHash":self.digest,"requireConfirmation":confirmed}
        value=json.loads(self.r.m.call(["docker","exec","-i","--workdir","/app",self.r.api["Id"],
            "node","--input-type=module","-e",DATABASE_CHECK],data=json.dumps(payload).encode(),timeout=20))
        if (set(value)!={"verified","enabled","empty","confirmed"} or value["verified"] is not True or
            value["enabled"] is not False or value["empty"] is not True or type(value["confirmed"]) is not bool or
            (confirmed and value["confirmed"] is not True)):
            raise Failure("private_node_verification_failed")
        self.report["credentialsVerified"]=True
    def heartbeat(self):
        self.phase("heartbeat")
        value=post("heartbeat",{**self.identity,"healthy":True,"version":"abysscore-awg-check/1","peerCount":0},self.credential["token"])
        if value!={"health":"online","reserved":0,"mode":"observe_only"}:
            raise Failure("heartbeat_not_accepted")
        self.report["heartbeatAccepted"]=True
    def plan(self):
        self.phase("plan")
        value=post("plan",self.identity,self.credential["token"])
        if not validate_plan(value,self.digest):raise Failure("unexpected_agent_plan")
        self.report.update(planAccepted=True,planPeerCount=0)
    def ack(self):
        self.phase("empty_ack")
        if post("ack",{**self.identity,"results":[]},self.credential["token"])!={"accepted":0}:
            raise Failure("empty_ack_not_accepted")
        self.report["emptyAckAccepted"]=True
    def verify_unchanged(self):
        self.phase("verify_unchanged")
        self.r.check_empty()
        if self.h.STATE.read_bytes()!=self.r.original_state:raise Failure("managed_state_changed")
        if self.r.m.snapshot()!=self.r.legacy:raise Failure("legacy_changed")
        if self.r.m.inspect("backend-api-1")["Id"]!=self.r.api["Id"] or not self.r.m.api_healthy():
            raise Failure("api_changed_or_unhealthy")
        self.report.update(leaseUnchanged=True,legacyUnchanged=True,apiHealthy=True,enabled=False,
            customerProvisioningEnabled=False,readyForAgentInstallation=True)
    def finish(self,state,reason=None):
        self.report["status"]=state
        if reason:self.report["reason"]=reason
        self.phase(state)
        return self.report

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    mode=parser.add_mutually_exclusive_group(required=True);mode.add_argument("--run",action="store_true");mode.add_argument("--status",action="store_true")
    args=parser.parse_args()
    if os.name!="posix" or os.geteuid()!=0:raise Failure("run_on_vps_as_root")
    os.umask(0o077);reg=helper();lease=reg.load_helper()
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
        result=execute(Check(reg));print(json.dumps(result,indent=2));return 0 if result["status"]=="passed" else 1
    finally:
        for fd in locks:os.close(fd)

if __name__=="__main__":
    try:raise SystemExit(main())
    except Exception as error:
        print(json.dumps({"status":"failed","reason":str(error) if isinstance(error,Failure) else "check_preflight_failed"}))
        raise SystemExit(1)
