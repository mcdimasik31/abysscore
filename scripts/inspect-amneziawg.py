#!/usr/bin/env python3
"""Read-only AmneziaWG inventory. Never emits config values, keys, endpoints of clients or environment."""
import hashlib
import ipaddress
import json
from pathlib import PurePosixPath
import re
import subprocess
import time

CONTAINER = "amnezia-awg2"
API = "backend-api-1"
FIELD = re.compile(r"^\s*([A-Za-z][A-Za-z0-9_]{0,39})\s*=")
INTERFACE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$")
KEY = re.compile(r"^[A-Za-z0-9+/]{43}=$")
KNOWN_FIELDS = {x.lower():x for x in (
    "Address","DNS","PrivateKey","ListenPort","MTU","Table","FwMark","SaveConfig",
    "PreUp","PostUp","PreDown","PostDown","Jc","Jmin","Jmax","S1","S2","S3","S4",
    "H1","H2","H3","H4","I1","I2","I3","I4","I5","HeaderProtectionKey",
    "ContentPaddingAddition","RekeyAfterTime","RekeyTimeout","RejectAfterTime",
    "KeepaliveTimeout","MaxHandshakeAttempts","RandomTrailers","DisableCookies")}

def run(args, data=None, limit=1048576):
    try:
        p = subprocess.run(args, input=data, capture_output=True, timeout=12, check=False)
        if p.returncode or len(p.stdout)>limit:
            return None
        return p.stdout
    except (OSError, subprocess.SubprocessError):
        return None

def inside(args):
    return run(["docker","exec",CONTAINER,*args])

def text(value):
    return value.decode("utf-8",errors="replace").strip() if value is not None else ""

def config_summary(data):
    """Only field names in [Interface] and section counts; not one value is returned."""
    if data is None or len(data)>65536:
        return {"readable":False}
    current = None
    names = set()
    peers = 0
    for line in data.decode("utf-8-sig",errors="replace").splitlines():
        stripped = line.strip()
        if stripped.lower()=="[interface]":
            current = "interface"
        elif stripped.lower()=="[peer]":
            current = "peer"; peers += 1
        elif stripped.startswith("["):
            current = None
        elif current=="interface":
            match=FIELD.match(line)
            if match and match[1].lower() in KNOWN_FIELDS:names.add(KNOWN_FIELDS[match[1].lower()])
    return {"readable":True,"interfaceFields":sorted(names),"peerSections":peers,
            "headerProtectionConfigured":any(x.lower()=="headerprotectionkey" for x in names)}

def fingerprint(value):
    value=text(value)
    return "sha256:"+hashlib.sha256(value.encode()).hexdigest()[:20] if KEY.fullmatch(value) else None

def peer_routes(data):
    """Aggregate addresses without returning peer keys or remote endpoints."""
    count = 0
    networks = set()
    for line in text(data).splitlines():
        parts=line.split(maxsplit=1)
        if len(parts)!=2 or not KEY.fullmatch(parts[0]):continue
        count+=1
        for address in re.split(r"[\s,]+",parts[1]):
            try:
                network=ipaddress.ip_network(address,strict=False)
            except ValueError:continue
            if network.version==4 and network.prefixlen==32:
                networks.add(str(network.supernet(new_prefix=24)))
            elif network.version==6 and network.prefixlen>=64:
                networks.add(str(network.supernet(new_prefix=64)))
    return {"peerCount":count,"addressBlocks":sorted(networks)}

def handshakes(data, now=None):
    now=time.time() if now is None else now
    total=recent=0
    for line in text(data).splitlines():
        parts=line.split()
        if len(parts)!=2 or not KEY.fullmatch(parts[0]):continue
        try:value=int(parts[1])
        except ValueError:continue
        total+=1
        if value>0 and 0<=now-value<=180:recent+=1
    return {"reportedPeers":total,"recentHandshakes":recent}

def addresses(data):
    result=[]
    for family,address in re.findall(r"\s(inet6?)\s([0-9a-fA-F:./]+)",text(data)):
        try:result.append(str(ipaddress.ip_interface(address)))
        except ValueError:continue
    return sorted(set(result))

def port(value):
    raw=text(value)
    return int(raw) if raw.isdigit() and 1<=int(raw)<=65535 else None

def version(value):
    raw=text(value)
    # A CLI version is optional. Do not echo arbitrary command output.
    match=re.search(r"(?:amneziawg|wireguard|awg)(?:-tools)?\s+v?([0-9][A-Za-z0-9._+-]{0,60})",raw,re.I)
    return match[1] if match else None

def valid_config_path(path):
    value=PurePosixPath(path)
    return (path.startswith("/opt/amnezia/") and path.endswith(".conf") and
            ".." not in value.parts and not any(ord(c)<32 for c in path) and len(path)<=240)

def catalog():
    # Fixed aggregate SELECT only; no tokens, passwords or account identifiers.
    program = """import {createPool} from './src/db.js';
const p=createPool();try{
const{rows}=await p.query("SELECT s.protocol,count(*)::int AS servers,count(n.server_id)::int AS registered_nodes,count(*) FILTER(WHERE s.enabled)::int AS enabled,count(*) FILTER(WHERE n.provision_enabled)::int AS provisioning FROM vpn_servers s LEFT JOIN vpn_nodes n ON n.server_id=s.id GROUP BY s.protocol ORDER BY s.protocol");
console.log(JSON.stringify(rows.map(r=>({protocol:r.protocol==='AmneziaWG'?'AmneziaWG':r.protocol==='WireGuard'?'WireGuard':'other',servers:r.servers,registeredNodes:r.registered_nodes,enabled:r.enabled,provisioning:r.provisioning}))));
}finally{await p.end()}"""
    raw=run(["docker","exec","-i",API,"node","--input-type=module"],program.encode())
    try:return json.loads(raw) if raw else None
    except (ValueError,TypeError):return None

def inspect():
    raw=run(["docker","inspect",CONTAINER])
    if not raw:return {"status":"unavailable","container":CONTAINER}
    try:info=json.loads(raw)[0]
    except (ValueError,IndexError,TypeError):return {"status":"invalid_inventory"}
    if not info.get("State",{}).get("Running"):
        return {"status":"not_running","container":CONTAINER}
    image=info.get("Image","")
    report={"status":"ok","readOnly":True,"container":CONTAINER,
        "imageId":image if re.fullmatch(r"sha256:[0-9a-f]{64}",image) else None,
        "cliVersion":version(inside(["awg","--version"])),
        "publishedUdpPorts":[],
        "ipv4Forwarding":text(inside(["cat","/proc/sys/net/ipv4/ip_forward"]))=="1",
        "interfaces":[]}
    for name,bindings in (info.get("NetworkSettings",{}).get("Ports") or {}).items():
        if not re.fullmatch(r"\d+/udp",name):continue
        for binding in bindings or []:
            host=port(str(binding.get("HostPort","")).encode())
            if host:report["publishedUdpPorts"].append(host)
    report["publishedUdpPorts"]=sorted(set(report["publishedUdpPorts"]))
    for interface in text(inside(["awg","show","interfaces"])).split()[:16]:
        if not INTERFACE.fullmatch(interface):continue
        item={"name":interface,
            "listenPort":port(inside(["awg","show",interface,"listen-port"])),
            "serverKeyFingerprint":fingerprint(inside(["awg","show",interface,"public-key"])),
            "addresses":addresses(inside(["ip","-o","address","show","dev",interface]))}
        raw=inside(["ip","-d","-j","link","show","dev",interface])
        try:kind=json.loads(raw)[0].get("linkinfo",{}).get("info_kind")
        except (ValueError,TypeError,IndexError):kind=None
        item["linkKind"]=kind if isinstance(kind,str) and re.fullmatch(r"[a-z0-9_-]{1,24}",kind) else None
        item.update(peer_routes(inside(["awg","show",interface,"allowed-ips"])))
        item.update(handshakes(inside(["awg","show",interface,"latest-handshakes"])))
        report["interfaces"].append(item)
    # Configs are read privately. Only field names/presence are returned.
    found=inside(["find","/opt/amnezia","-maxdepth","4","-type","f","-name","*.conf"])
    report["configurationShapes"]=[]
    for path in text(found).splitlines()[:20]:
        if valid_config_path(path):
            report["configurationShapes"].append(config_summary(inside(["head","-c","65537",path])))
    report["catalog"]=catalog()
    return report

if __name__=="__main__":
    try:print(json.dumps(inspect(),indent=2))
    except Exception:print('{"status":"probe_failed","readOnly":true}')
