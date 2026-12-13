#!/usr/bin/env python3
"""Read only public keys and transfer counters. No endpoints, private keys or dump output."""
import base64, hashlib, json, os, re, subprocess, time, fcntl
from pathlib import Path
KEY=re.compile(r"[A-Za-z0-9+/]{43}=")
SOURCES=(("WireGuard","amnezia-wireguard","wg","wg0"),("AmneziaWG","amnezia-awg2","awg","awg0"))
BACKEND="/opt/abysscore/backend"
LOCK="/root/.local/state/abysscore/deploy.lock"
def run(args,timeout=3):
    return subprocess.run(args,capture_output=True,text=True,timeout=timeout,check=True).stdout.strip()
def parse_transfer(text):
    if len(text)>65536: raise ValueError("oversized")
    peers=[]; seen=set()
    for line in text.splitlines():
        key,rx,tx=line.split()
        if not KEY.fullmatch(key) or key in seen or not re.fullmatch(r"[0-9]{1,20}",rx) or not re.fullmatch(r"[0-9]{1,20}",tx): raise ValueError("invalid peer")
        rx,tx=int(rx),int(tx)
        if max(rx,tx)>2**64-1: raise ValueError("invalid counter")
        seen.add(key);peers.append({"public_key":key,"rx":rx,"tx":tx})
    if len(peers)>253: raise ValueError("too many peers")
    return peers
def source(protocol,container,tool,iface):
    def identity():
        return run(["docker","inspect","--type","container","--format","{{.Id}}|{{.State.StartedAt}}",container])
    def read(field):
        return run(["docker","exec",container,tool,"show",iface,field])
    before=identity(); key=read("public-key")
    if not KEY.fullmatch(key): raise ValueError("invalid server key")
    peers=parse_transfer(read("transfer"))
    if before!=identity() or key!=read("public-key"): raise ValueError("source changed")
    generation=hashlib.sha256((Path("/proc/sys/kernel/random/boot_id").read_text().strip()+"|"+before+"|"+key).encode()).hexdigest()
    return {"protocol":protocol,"interface":iface,"server_key":key,"generation":generation,"at":int(time.time()),"peers":peers}
def main():
    os.umask(0o077)
    Path(LOCK).parent.mkdir(parents=True,exist_ok=True,mode=0o700)
    with open(LOCK,"a") as deploy:
        try: fcntl.flock(deploy,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:return
        batch=[]
        for args in SOURCES:
            try: batch.append(source(*args))
            except (OSError,ValueError,subprocess.SubprocessError): print("TRAFFIC PRO source unavailable:",args[0],flush=True)
        encoded=base64.b64encode(json.dumps(batch,separators=(",",":")).encode()).decode("ascii")
        # Only base64 alphabet is interpolated. No shell, no request-supplied SQL.
        sql="SELECT ingest_local_vpn_traffic(convert_from(decode('"+encoded+"','base64'),'UTF8')::jsonb);"
        p=subprocess.run(["docker","compose","-f",BACKEND+"/compose.yaml","--project-directory",BACKEND,"exec","-T","db","psql","-X","-qAt","-v","ON_ERROR_STOP=1","-U","abysscore","-d","abysscore"],input=sql,text=True,cwd=BACKEND,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=20)
        if p.returncode: raise SystemExit("TRAFFIC PRO database ingestion failed")
        print("TRAFFIC PRO snapshot recorded",flush=True)
if __name__=="__main__":main()
