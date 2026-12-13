#!/usr/bin/env python3
"""Root-side bounded collector; publish only sanitized metrics, never Docker socket or logs."""
import json, os, shutil, subprocess, tempfile, time
from pathlib import Path
from analytics import history, vpn_summary, backup_summary
from operations import snapshot as operations_snapshot

OUT = Path("/var/lib/abysscore/metrics")
NAMES = ("backend-api-1","backend-db-1","abysscore-https","abysscore-admin-private",
         "amnezia-awg2","amnezia-wireguard","amnezia-openvpn","amnezia-ipsec","amnezia-mtproxy")

def cpu():
    v = list(map(int, Path("/proc/stat").read_text().splitlines()[0].split()[1:9]))
    return sum(v), v[3]+v[4]

def network():
    # Physical/default-facing interface only; avoid counting Docker traffic twice.
    routes = Path("/proc/net/route").read_text().splitlines()[1:]
    defaults = [r.split() for r in routes if len(r.split()) >= 8 and r.split()[1]=="00000000" and int(r.split()[3],16)&2]
    if not defaults:
        return None
    iface = min(defaults,key=lambda r:int(r[6]))[0]
    base = Path("/sys/class/net")/iface/"statistics"
    return iface, int((base/"rx_bytes").read_text()), int((base/"tx_bytes").read_text())

def containers():
    result=[]
    fmt="{{.State.Status}}|{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}|{{.RestartCount}}"
    for name in NAMES:
        try:
            p=subprocess.run(["docker","inspect","--type","container","--format",fmt,name],capture_output=True,text=True,timeout=2)
            if p.returncode:
                result.append({"name":name,"status":"unavailable","health":"unknown","restarts":None})
                continue
            status, health, restarts=p.stdout.strip().split("|")
            result.append({"name":name,"status":status,"health":health,"restarts":int(restarts)})
        except (OSError,ValueError,subprocess.TimeoutExpired):
            result.append({"name":name,"status":"unknown","health":"unknown","restarts":None})
    return result

def certificate():
    try:
        p=subprocess.run(["openssl","x509","-in","/etc/letsencrypt/live/abysscore/fullchain.pem","-noout","-enddate"],capture_output=True,text=True,timeout=3,check=True)
        from datetime import datetime, timezone
        return datetime.strptime(p.stdout.strip().split("=",1)[1], "%b %d %H:%M:%S %Y GMT").replace(tzinfo=timezone.utc).timestamp()
    except (OSError,ValueError,IndexError,subprocess.SubprocessError,AttributeError):
        return None

def main():
    a, idle_a=cpu()
    try: n1=network()
    except (OSError,ValueError): n1=None
    t=time.monotonic()
    time.sleep(1)
    b,idle_b=cpu()
    try: n2=network()
    except (OSError,ValueError): n2=None
    elapsed=time.monotonic()-t
    mem={l.split(":")[0]:int(l.split()[1])*1024 for l in Path("/proc/meminfo").read_text().splitlines() if l.startswith(("MemTotal:","MemAvailable:"))}
    disk=shutil.disk_usage("/")
    net=None
    if n1 and n2 and n1[0]==n2[0] and n2[1]>=n1[1] and n2[2]>=n1[2]:
        net={"interface":n2[0],"rxBytes":n2[1],"txBytes":n2[2],"rxBytesPerSecond":round((n2[1]-n1[1])/elapsed),"txBytesPerSecond":round((n2[2]-n1[2])/elapsed)}
    data={"version":1,"sampledAt":int(time.time()),"cpuPercent":round(max(0,min(100,100*(1-(idle_b-idle_a)/(b-a)))),1) if b>a else None,
          "memory":{"totalBytes":mem["MemTotal"],"availableBytes":mem["MemAvailable"]},
          "disk":{"totalBytes":disk.total,"usedBytes":disk.used},
          "uptimeSeconds":int(float(Path("/proc/uptime").read_text().split()[0])),
          "network":net,"containers":containers(),"certificateExpiresAt":certificate()}
    # Database backup marker contains only a timestamp, not backup paths or credentials.
    try: data["lastBackupAt"]=int((OUT/"last-backup").read_text().strip())
    except (OSError,ValueError): data["lastBackupAt"]=None
    OUT.mkdir(parents=True,exist_ok=True,mode=0o755)
    OUT.chmod(0o755)
    data["vpn"]=vpn_summary()
    data["backups"]=backup_summary()
    try: history(data,OUT)
    except (OSError,ValueError,TypeError,KeyError,ZeroDivisionError) as e:
        print("History update failed:",type(e).__name__,flush=True)
    try: operations_snapshot(data,OUT)
    except (OSError,ValueError,TypeError,KeyError,ZeroDivisionError) as e:
        print("Operations snapshot failed:",type(e).__name__,flush=True)
    fd,tmp=tempfile.mkstemp(prefix=".metrics-",dir=OUT)
    try:
        with os.fdopen(fd,"w") as f:
            json.dump(data,f,allow_nan=False)
            f.flush()
            os.fsync(f.fileno())
            os.fchmod(f.fileno(),0o644)
        os.replace(tmp,OUT/"host.json")
    finally:
        if os.path.exists(tmp): os.unlink(tmp)

if __name__=="__main__":
    main()
