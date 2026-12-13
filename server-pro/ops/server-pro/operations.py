"""Bounded host diagnostics. No raw logs, credentials, endpoints, or command inputs from API."""
import hashlib, json, os, re, subprocess, time, http.client
from pathlib import Path
from analytics import atomic, PRIVATE

UNITS=("abysscore-metrics.timer","abysscore-backup.timer","abysscore-ssl.timer",
       "abysscore-admin-network.timer","abysscore-backup.service","abysscore-ssl.service",
       "abysscore-admin-network.service","abysscore-restore.timer","abysscore-restore.service","abysscore-backup-worker.timer","abysscore-backup-worker.service","abysscore-traffic.timer","abysscore-traffic.service","abysscore-update.timer","abysscore-update.service")
CORE=("backend-api-1","backend-db-1","abysscore-https","abysscore-admin-private")
VPN=("amnezia-awg2","amnezia-wireguard","amnezia-openvpn","amnezia-ipsec","amnezia-mtproxy")
STATES=("ok","warning","failed","unknown")
LIMIT=200

def command(args,timeout=2):
    return subprocess.run(args,capture_output=True,text=True,timeout=timeout,check=True).stdout.strip()

def unit_status():
    try:
        # One bounded invocation; no journal messages or command lines.
        out=subprocess.run(["systemctl","show","--property=Id,LoadState,ActiveState,Result","--",*UNITS],capture_output=True,text=True,timeout=2).stdout
        result={}
        for block in out.split("\n\n"):
            values=dict(line.split("=",1) for line in block.splitlines() if "=" in line)
            if values.get("Id") not in UNITS: continue
            if values.get("LoadState")!="loaded": continue
            active=values.get("ActiveState")
            service=values["Id"].endswith(".service")
            # A normal oneshot execution is not an incident; the terminal result is checked on completion.
            result[values["Id"]]=("failed" if active=="failed" else
                "ok" if service and active in ("activating","active","deactivating") else
                "failed" if values.get("Result") not in (None,"","success") else
                "ok" if active=="active" or (active=="inactive" and service and values.get("Result")=="success") else
                "warning" if active in ("inactive","activating","deactivating") else "unknown")
        return {name:result.get(name,"unknown") for name in UNITS}
    except (OSError,ValueError,subprocess.SubprocessError):
        return {name:"unknown" for name in UNITS}

def api_probe():
    conn=http.client.HTTPConnection("127.0.0.1",18080,timeout=2)
    try:
        conn.request("GET","/health")
        r=conn.getresponse()
        return "ok" if r.status==200 and json.loads(r.read(512))=={"status":"ok"} else "failed"
    except (OSError,ValueError,http.client.HTTPException): return "failed"
    finally: conn.close()

def revision():
    root="/opt/abysscore"
    result={}
    for name,ref in (("checkout","HEAD"),("cachedOriginMain","refs/remotes/origin/main")):
        try:
            v=command(["git","-C",root,"rev-parse","--verify",ref],timeout=1)
            result[name]=v if re.fullmatch(r"[a-f0-9]{40}",v) else None
        except (OSError,subprocess.SubprocessError): result[name]=None
    return result

def checks(data,units,api):
    result={"api_http":api}
    for name in UNITS: result[name]=units.get(name,"unknown")
    containers={c["name"]:c for c in data.get("containers",[])}
    for name in CORE+VPN:
        c=containers.get(name,{})
        status=c.get("status")
        health=c.get("health")
        result[name]="unknown" if status in (None,"unknown","unavailable") else "failed" if status!="running" or health=="unhealthy" else "warning" if health=="starting" else "ok"
    for name in ("WireGuard","AmneziaWG"):
        v=next((v for v in data.get("vpn",[]) if v["name"]==name),{})
        result[name+"_stats"]="ok" if v.get("state")=="available" else "unknown"
    now=data["sampledAt"]
    expires=data.get("certificateExpiresAt")
    last=data.get("lastBackupAt")
    result["ssl_file"]="unknown" if expires is None else "failed" if expires<=now else "warning" if expires-now<=86400 else "ok"
    result["backup_age"]="unknown" if last is None or last>now+5 else "warning" if now-last>93600 else "ok"
    m,d=data["memory"],data["disk"]
    result["cpu"]="unknown" if data["cpuPercent"] is None else "warning" if data["cpuPercent"]>=90 else "ok"
    result["ram"]="warning" if m["availableBytes"]/m["totalBytes"]<=.1 else "ok"
    result["disk"]="warning" if d["usedBytes"]/d["totalBytes"]>=.85 else "ok"
    return result

def events(now,current,private=PRIVATE):
    private.mkdir(parents=True,exist_ok=True,mode=0o700)
    private.chmod(0o700)
    path=private/"health-events.json"
    try:
        if path.stat().st_size>131072: raise ValueError("oversized")
        raw=json.loads(path.read_text())
        previous=raw["current"]
        old=raw["events"]
        if not isinstance(previous,dict) or not isinstance(old,list): raise ValueError("invalid")
    except (OSError,ValueError,KeyError,TypeError):
        previous={};old=[]
    old=[e for e in old if isinstance(e,dict) and e.get("check") in current and e.get("state") in STATES and type(e.get("at")) is int and now-2592000<=e["at"]<=now][-LIMIT:]
    for key,state in current.items():
        if previous.get(key)==state: continue
        if key in previous or state!="ok":
            old.append({"at":now,"check":key,"state":state})
            print("SERVER PRO HEALTH",key,state,flush=True)
    old=old[-LIMIT:]
    atomic(path,{"current":current,"events":old},0o600)
    return list(reversed(old))

def snapshot(data,out,private=PRIVATE):
    now=data["sampledAt"]
    current=checks(data,unit_status(),api_probe())
    atomic(out/"operations.json",{"version":1,"sampledAt":now,"checks":current,
        "events":events(now,current,private),"revision":revision()},0o644)

def peer_id(protocol,key):
    # Public keys have high entropy. Domain separate protocols, expose no actual key.
    return hashlib.sha256((protocol+":"+key).encode("ascii")).hexdigest()[:24]

def peer_rows(protocol,hand,transfer,now):
    if hand.keys()!=transfer.keys(): raise ValueError("peer set changed")
    rows=[]
    for key,t in hand.items():
        rx,tx=transfer[key]
        if min(t,rx,tx)<0 or t>now+5: raise ValueError("invalid counters")
        rows.append({"id":peer_id(protocol,key),"lastHandshakeAt":t or None,"rxBytes":rx,"txBytes":tx})
    rows.sort(key=lambda r:(-(r["lastHandshakeAt"] or 0),r["id"]))
    return rows[:50]
