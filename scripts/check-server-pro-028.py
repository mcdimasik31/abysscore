#!/usr/bin/env python3
"""Read-only preflight for upgrading the existing SERVER PRO from schema 027 to 028."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import urllib.error
import urllib.request

LIVE=Path("/opt/abysscore/backend")
MANIFEST=Path(__file__).with_name("server-pro-028-manifest.json")
PHASE="manifest"


def git_blob(data):
    data=data.replace(b"\r\n",b"\n")
    return hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()


def source_report(root,expected):
    differences=[]
    for name,wanted in expected.items():
        path=root/name
        try:
            if path.is_symlink() or any(parent.is_symlink() for parent in path.parents):
                raise ValueError()
            if git_blob(path.read_bytes())!=wanted: differences.append(name)
        except (OSError,ValueError):
            differences.append(name)
    extras=[]
    for name in ("src","db","admin-web"):
        directory=root/name
        if directory.is_symlink(): extras.append(name);continue
        for path in directory.rglob("*"):
            if path.is_file() or path.is_symlink():
                relative=path.relative_to(root).as_posix()
                if relative not in expected:extras.append(relative)
    return {"matchesBaseline":not differences and not extras,"differentOrMissing":differences,"unexpected":extras}


def private_file(path):
    try:
        info=path.lstat()
        return (stat.S_ISREG(info.st_mode) and info.st_uid==0 and
                stat.S_IMODE(info.st_mode)&0o077==0 and not path.parent.is_symlink())
    except OSError:return False


def command(args,input=None):
    value=subprocess.run(args,input=input,capture_output=True,text=True,timeout=25,check=False)
    if value.returncode:raise RuntimeError("command_failed")
    return value.stdout


def env_map(info):
    return dict(item.split("=",1) for item in info["Config"].get("Env",[]) if "=" in item)


def environment_matches(configured,actual,defaults):
    configured={k:str(v) for k,v in configured.items() if v is not None}
    return (all(actual.get(k)==v for k,v in configured.items()) and
            all(k in configured or defaults.get(k)==v for k,v in actual.items()))


def compose_report(info,root):
    labels=info["Config"].get("Labels") or {}
    files=labels.get("com.docker.compose.project.config_files","").split(",")
    envs=[p for p in labels.get("com.docker.compose.project.environment_file","").split(",") if p]
    expected=[str(root/"compose.yaml"),str(root/"compose.server-pro.yaml")]
    matches=(labels.get("com.docker.compose.project")=="backend" and
             labels.get("com.docker.compose.project.working_dir")==str(root) and files==expected and
             envs in ([],[str(root/".env")]) and info["State"].get("Running") is True)
    return {"matchesKnownInvocation":matches,"health":(info["State"].get("Health") or {}).get("Status","unknown")}


def runtime_program(expected):
    return r"""
import fs from 'node:fs';import crypto from 'node:crypto';import pg from 'pg';
const expected=EXPECTED;
const mismatches=[];
for(const [name,wanted] of Object.entries(expected)){
 try{
  if(fs.lstatSync(name).isSymbolicLink())throw Error();
  const data=Buffer.from(fs.readFileSync(name,'utf8').replaceAll('\r\n','\n'),'utf8');
  const hash=crypto.createHash('sha1').update('blob '+data.length+'\0').update(data).digest('hex');
  if(hash!==wanted)mismatches.push(name);
 }catch{mismatches.push(name)}
}
const pool=new pg.Pool({connectionString:process.env.DATABASE_URL,max:1,connectionTimeoutMillis:5000});
try{
 const client=await pool.connect();
 try{
  await client.query('BEGIN READ ONLY');
  await client.query("SET LOCAL statement_timeout='5s'");
  const {rows:[schema]}=await client.query(
   "SELECT EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema='public' AND table_name='accounts' AND column_name='email_verified_at') AS email, "+
   "to_regclass('vpn_catalog_migrations') IS NOT NULL AS catalog, "+
   "EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema='public' AND table_name='vpn_subscriptions' AND column_name='lifetime') AS lifetime, "+
   "EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema='public' AND table_name='vpn_access_keys' AND column_name='key_version') AS key_version, "+
   "to_regclass('vpn_device_invitations') IS NOT NULL AS invitations, "+
   "EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema='public' AND table_name='vpn_nodes' AND column_name='awg_profile_ciphertext') AS awg_profiles, "+
   "pg_database_size(current_database())::text AS database_bytes");
  await client.query('ROLLBACK');
  console.log(JSON.stringify({runtimeMismatches:mismatches,schema,
   emailEnabled:process.env.ABYSSCORE_EMAIL_REGISTRATION==='true',
   smtpConfigured:['SMTP_HOST','SMTP_USER','SMTP_PASSWORD','SMTP_FROM','EMAIL_CODE_SECRET'].every(k=>Boolean(process.env[k])),
   mfaKeyConfigured:/^[a-fA-F0-9]{64}$/.test(process.env.MFA_ENCRYPTION_KEY||'')}));
 }finally{client.release()}
}catch{process.exitCode=1}finally{await pool.end()}
""".replace("EXPECTED",json.dumps(expected))


def public_ready():
    try:
        with urllib.request.urlopen("https://89.127.210.211:8443/v1/plans",timeout=10) as response:
            return False
    except urllib.error.HTTPError as error:
        return error.code==401
    except Exception:return False


def assess(report):
    schema=report["runtime"]["schema"]
    return (report["source"]["matchesBaseline"] and report["compose"]["matchesKnownInvocation"] and
            report["compose"]["health"]=="healthy" and report["privateEnvironment"] and
            report["environmentMatchesContainer"] and report["internalHealthy"] and report["publicTlsReachable"] and
            not report["runtime"]["runtimeMismatches"] and report["runtime"]["emailEnabled"] and
            report["runtime"]["smtpConfigured"] and report["runtime"]["mfaKeyConfigured"] and
            schema["email"] and all(schema[k] for k in ("catalog","lifetime","key_version","invitations")) and not schema["awg_profiles"] and
            all(report["managedAwg"].values()) and
            report["diskFreeBytes"]>=max(4*1024**3,3*int(schema["database_bytes"])+2*1024**3))


def inspect_server(manifest):
    global PHASE
    PHASE="inspect_container"
    expected=manifest["baseline"]
    info=json.loads(command(["docker","inspect","backend-api-1"]))[0]
    compose=compose_report(info,LIVE)
    report={"baselineRevision":manifest["baselineRevision"],"targetRevision":manifest["targetRevision"],
            "source":source_report(LIVE,expected),"compose":compose,"privateEnvironment":private_file(LIVE/".env")}
    if not compose["matchesKnownInvocation"] or not report["privateEnvironment"]:
        report["readyForRehearsal"]=False
        return report
    args=["docker","compose","--project-name","backend","--project-directory",str(LIVE),
          "--env-file",str(LIVE/".env"),"-f",str(LIVE/"compose.yaml"),"-f",str(LIVE/"compose.server-pro.yaml")]
    PHASE="compose_configuration"
    model=json.loads(command(args+["config","--format","json"]))
    image=json.loads(command(["docker","image","inspect",info["Image"]]))[0]
    report["environmentMatchesContainer"]=environment_matches(model["services"]["api"]["environment"],env_map(info),env_map(image))
    runtime_expected={p:sha for p,sha in expected.items() if p.startswith(("src/","db/","admin-web/")) or p in ("package.json","package-lock.json")}
    PHASE="running_image_and_database"
    runtime=json.loads(command(["docker","exec","backend-api-1","node","--input-type=module","-e",runtime_program(runtime_expected)]))
    # Explicit whitelist: neither Docker environment nor database/user rows leave this process.
    report["runtime"]={k:runtime[k] for k in ("runtimeMismatches","schema","emailEnabled","smtpConfigured","mfaKeyConfigured")}
    report["diskFreeBytes"]=shutil.disk_usage(LIVE).free
    try:
        with urllib.request.urlopen("http://127.0.0.1:18080/health",timeout=10) as response:
            report["internalHealthy"]=response.status==200 and json.load(response).get("status")=="ok"
    except Exception:report["internalHealthy"]=False
    report["publicTlsReachable"]=public_ready()
    PHASE="managed_awg_identity"
    report["managedAwg"]=managed_awg_report()
    report["readyForRehearsal"]=bool(assess(report))
    return report


def managed_awg_report(root=Path("/etc/abysscore/managed-awg"),state_path=Path("/root/abysscore-managed-awg-status.json")):
    if not private_file(state_path):raise RuntimeError("private_awg_state_required")
    state=json.loads(state_path.read_text())
    info=json.loads(command(["docker","inspect","abysscore-awg-managed"]))[0]
    labels=info.get("Config",{}).get("Labels") or {}
    identity=(state.get("status")=="installed" and state.get("container")=="abysscore-awg-managed" and
      state.get("interface")=="abyssawg0" and state.get("port")==41113 and state.get("pool")=="10.77.0.0/24" and
      state.get("endpoint")=="89.127.210.211" and info.get("Name")=="/abysscore-awg-managed" and
      info.get("Id")==state.get("containerId") and info.get("Image")==state.get("imageId") and
      isinstance(state.get("owner"),str) and len(state["owner"])==32 and
      labels.get("app.abysscore.managed-awg")==state["owner"] and
      info.get("HostConfig",{}).get("NetworkMode")=="bridge" and not info.get("HostConfig",{}).get("Privileged") and
      info["HostConfig"].get("PortBindings")=={"41113/udp":[{"HostIp":"89.127.210.211","HostPort":"41113"}]})
    if not identity:raise RuntimeError("managed_awg_identity_mismatch")
    wanted=state.get("fileHashes",{})
    private=(not root.is_symlink() and (root.stat().st_mode&0o077)==0 and
      set(wanted)=={"entrypoint.sh","engine.conf","profile.json"} and
      all(private_file(root/name) and hashlib.sha256((root/name).read_bytes()).hexdigest()==digest for name,digest in wanted.items()))
    if not private:raise RuntimeError("managed_awg_files_changed")
    cid=info["Id"]
    pub=command(["docker","exec",cid,"awg","show","abyssawg0","public-key"]).strip()
    fingerprint="sha256:"+hashlib.sha256(pub.encode()).hexdigest()[:20]
    old=command(["docker","exec","amnezia-awg2","awg","show","awg0","public-key"]).strip()
    old_peers=command(["docker","exec","amnezia-awg2","awg","show","awg0","peers"]).split()
    command(["docker","exec",cid,"iptables","-t","nat","-C","POSTROUTING","-s","10.77.0.0/24","-o","eth0","-j","MASQUERADE"])
    return {
      "identityMatches":identity,
      "privateFilesUnchanged":private,
      "healthy":info.get("State",{}).get("Running") is True and info["State"].get("Health",{}).get("Status")=="healthy",
      "publicKeyMatches":pub==state.get("serverPublicKey") and fingerprint==state.get("serverKeyFingerprint"),
      "empty":not command(["docker","exec",cid,"awg","show","abyssawg0","peers"]).strip(),
      "legacyPreserved":"sha256:"+hashlib.sha256(old.encode()).hexdigest()[:20]=="sha256:d9c61658b4aa132c053d" and len(old_peers)==state.get("legacyPeerCount")==4,
      "registrationStillDisabled":state.get("apiRegistered") is False and state.get("customerProvisioningEnabled") is False
    }


def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.parse_args()
    if os.name!="posix" or os.geteuid()!=0:
        print("Run on the VPS through SSH as root.");return 2
    try:
        manifest=json.loads(MANIFEST.read_text(encoding="utf-8"))
        report=inspect_server(manifest)
        print(json.dumps(report,indent=2))
        return 0 if report["readyForRehearsal"] else 1
    except Exception:
        print(json.dumps({"readyForRehearsal":False,"phase":PHASE,"error":"Preflight failed; services and database were not changed."}))
        return 2


if __name__=="__main__":
    raise SystemExit(main())
