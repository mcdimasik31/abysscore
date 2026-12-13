"""Local metrics history and read-only VPN/backup summaries. Never publish keys."""
import json, os, tempfile, time, subprocess, re
from pathlib import Path

FIELDS=("cpu","ram","disk","rx","tx")
RANGES={"24h":(86400,300),"7d":(604800,1800),"30d":(2592000,7200)}
PRIVATE=Path("/var/lib/abysscore/history")
BACKUPS=Path("/var/backups/abysscore")

def atomic(path,data,mode):
    fd,tmp=tempfile.mkstemp(prefix=".snapshot-",dir=path.parent)
    try:
        with os.fdopen(fd,"w") as f:
            json.dump(data,f,allow_nan=False,separators=(",",":"))
            os.fchmod(f.fileno(),mode)
        os.replace(tmp,path)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)

def sample(data):
    m,d,n=data["memory"],data["disk"],data.get("network") or {}
    return {"t":data["sampledAt"],"cpu":data["cpuPercent"],
            "ram":round(100*(1-m["availableBytes"]/m["totalBytes"]),1),
            "disk":round(100*d["usedBytes"]/d["totalBytes"],1),
            "rx":n.get("rxBytesPerSecond"),"tx":n.get("txBytesPerSecond")}

def aggregate(rows,now,window,step):
    buckets={}
    for row in rows:
        t=row["t"]
        if now-window<=t<=now:
            buckets.setdefault(t//step*step,[]).append(row)
    result=[]
    for t,items in sorted(buckets.items()):
        p={"t":t}
        for key in FIELDS:
            values=[r[key] for r in items if r[key] is not None]
            p[key]=round(sum(values)/len(values),1) if values else None
        result.append(p)
    return result

def history(data,out,private=PRIVATE):
    now=data["sampledAt"]
    private.mkdir(parents=True,exist_ok=True,mode=0o700)
    private.chmod(0o700)
    source=private/"samples.json"
    try:
        if source.stat().st_size>4*1024*1024: raise ValueError("history oversized")
        rows=json.loads(source.read_text())
        if not isinstance(rows,list): raise ValueError("invalid history")
    except FileNotFoundError: rows=[]
    # Only one sample per five-minute UTC bucket. Preserve gaps instead of inventing data.
    rows=[r for r in rows if now-2592000<=r["t"]<=now][-8640:]
    if rows and rows[-1]["t"]//300==now//300 and (out/"history.json").exists(): return
    if not rows or rows[-1]["t"]//300!=now//300: rows.append(sample(data))
    atomic(source,rows,0o600)
    atomic(out/"history.json",{"version":1,"sampledAt":now,"ranges":{k:aggregate(rows,now,*v) for k,v in RANGES.items()}},0o644)

def vpn_summary():
    from operations import peer_rows
    result=[]
    now=int(time.time())
    for name,tool,iface in (("AmneziaWG","awg","awg0"),("WireGuard","wg","wg0")):
        container="amnezia-awg2" if tool=="awg" else "amnezia-wireguard"
        try:
            def read(field):
                p=subprocess.run(["docker","exec",container,tool,"show",iface,field],capture_output=True,text=True,timeout=3,check=True)
                if len(p.stdout)>1024*1024: raise ValueError("too many peers")
                return [l.split() for l in p.stdout.splitlines() if l.strip()]
            hand={k:int(t) for k,t in read("latest-handshakes")}
            transfer={k:(int(rx),int(tx)) for k,rx,tx in read("transfer")}
            if hand.keys()!=transfer.keys(): raise ValueError("peer set changed")
            result.append({"name":name,"state":"available","peers":len(hand),"recent":sum(0<=now-t<=180 and t>0 for t in hand.values()),"lastHandshakeAt":max(hand.values(),default=0) or None,"rxBytes":sum(v[0] for v in transfer.values()),"txBytes":sum(v[1] for v in transfer.values()),"clients":peer_rows(name,hand,transfer,now)})
        except (OSError,ValueError,subprocess.SubprocessError):
            result.append({"name":name,"state":"unavailable"})
    return result

def backup_summary(root=BACKUPS,private=PRIVATE):
    try:
        rows=[]
        try: verified=json.loads((private/"restore.json").read_text())
        except (OSError,ValueError): verified={}
        if not isinstance(verified,dict): verified={}
        for p in root.iterdir():
            if not re.fullmatch(r"abysscore-\d{8}T\d{6}Z-[A-Za-z0-9]+",p.name) or p.is_symlink() or not p.is_dir(): continue
            dump=p/"database.dump"; manifest=p/"SHA256SUMS"
            if dump.is_symlink() or manifest.is_symlink() or not dump.is_file() or not manifest.is_file(): continue
            s=dump.stat()
            row={"createdAt":int(s.st_mtime),"bytes":s.st_size}
            if verified.get("archive")==p.name and verified.get("bytes")==s.st_size and verified.get("mtimeNs")==s.st_mtime_ns:
                row["restoreVerifiedAt"]=verified.get("verifiedAt")
            rows.append(row)
        rows.sort(key=lambda r:r["createdAt"],reverse=True)
        return {"state":"available","count":len(rows),"totalBytes":sum(r["bytes"] for r in rows),"recent":rows[:30]}
    except OSError:
        return {"state":"unavailable"}
