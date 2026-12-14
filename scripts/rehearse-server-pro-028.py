#!/usr/bin/env python3
"""Back up and rehearse SERVER PRO 028 on an isolated database. Never migrates the live DB."""
import argparse
from datetime import datetime,timezone
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path,PurePosixPath
import secrets
import signal
import subprocess
import tarfile
import tempfile
import time
import urllib.request

ROOT=Path("/root/abysscore-rehearsal-028")
STATUS=Path("/root/abysscore-rehearsal-028-status.json")
LABEL="app.abysscore.rehearsal028"
TARGET="afb74466d84c79ce46b2ed55a73c36a28160d074"
INVENTORY="import fs from 'node:fs';import crypto from 'node:crypto';import pg from 'pg';\nconst projection=JSON.parse(fs.readFileSync(0,'utf8')||'null');\nconst pool=new pg.Pool({connectionString:process.env.DATABASE_URL,max:1,connectionTimeoutMillis:5000});\nconst q=s=>'\"'+s.replaceAll('\"','\"\"')+'\"';\ntry{\n const db=await pool.connect();\n try{\n  await db.query('BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY');\n  await db.query(\"SET LOCAL statement_timeout='30s'\");\n  let columns=projection;\n  if(!columns){\n   const {rows}=await db.query(\"SELECT table_name,column_name FROM information_schema.columns WHERE table_schema='public' AND table_name IN (SELECT table_name FROM information_schema.tables WHERE table_schema='public' AND table_type='BASE TABLE') ORDER BY table_name,ordinal_position\");\n   columns={};for(const r of rows)(columns[r.table_name]??=[]).push(r.column_name);\n  }\n  const fingerprints={};\n  for(const [table,names] of Object.entries(columns)){\n   const {rows}=await db.query('SELECT jsonb_build_array('+names.map(q).join(',')+')::text AS value FROM public.'+q(table));\n   const hashes=rows.map(r=>crypto.createHash('sha256').update(r.value).digest('hex')).sort();\n   fingerprints[table]={count:hashes.length,digest:crypto.createHash('sha256').update(hashes.join('')).digest('hex')};\n  }\n  const {rows:plans}=await db.query(\"SELECT code,title,key_limit FROM vpn_plans WHERE code IN ('standard','family') ORDER BY code\");\n  const {rows:prices}=await db.query(\"SELECT plan_code,days,amount_minor,currency FROM vpn_prices WHERE enabled AND plan_code IN ('standard','family') ORDER BY plan_code,days\");\n  const {rows:[schema]}=await db.query(\"SELECT to_regclass('vpn_device_invitations') IS NOT NULL AS invitations, EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema='public' AND table_name='vpn_subscriptions' AND column_name='lifetime') AS lifetime, EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema='public' AND table_name='vpn_access_keys' AND column_name='key_version') AS key_version, (SELECT count(*)=3 FROM information_schema.columns WHERE table_schema='public' AND table_name='vpn_nodes' AND column_name IN ('awg_profile_ciphertext','awg_profile_hash','awg_confirmed_profile_hash')) AS awg_profiles\");\n  await db.query('ROLLBACK');console.log(JSON.stringify({columns,fingerprints,plans,prices,schema}));\n }finally{db.release()}\n}catch{process.exitCode=1}finally{await pool.end()}\n"


def private_write(path,data):
    path=Path(path)
    if path.is_symlink() or path.parent.is_symlink():raise RuntimeError("unsafe_file")
    path.parent.mkdir(parents=True,exist_ok=True)
    fd,tmp=tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd,"wb") as stream:
            if os.name=="posix":os.fchmod(stream.fileno(),0o600)
            stream.write(data);stream.flush();os.fsync(stream.fileno())
        os.replace(tmp,path)
    finally:
        if os.path.exists(tmp):os.unlink(tmp)


def load_preflight():
    path=Path(__file__).with_name("check-server-pro-028.py")
    content=path.read_bytes().replace(b"\r\n",b"\n")
    # Git object identity of the reviewed preflight, not an arbitrary local helper.
    if hashlib.sha1(b"blob "+str(len(content)).encode()+b"\0"+content).hexdigest()!="6e3c5c7cc10fc5592b9d148e8219f172e55226ed":
        raise RuntimeError("preflight_version_mismatch")
    spec=importlib.util.spec_from_file_location("preflight028",path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module


def extract_candidate(data,folder,expected,blob):
    found=set()
    with tarfile.open(fileobj=io.BytesIO(data),mode="r:gz") as archive:
        for member in archive:
            parts=PurePosixPath(member.name).parts
            if len(parts)<3 or parts[1]!="server-pro":continue
            relative="/".join(parts[2:])
            if relative not in expected:continue
            if relative in found or not member.isfile() or member.size>2*1024**2:
                raise RuntimeError("unsafe_archive_member")
            content=archive.extractfile(member).read()
            if blob(content)!=expected[relative]:raise RuntimeError("candidate_hash_mismatch")
            private_write(folder/relative,content);found.add(relative)
    if found!=set(expected):raise RuntimeError("incomplete_candidate")


def unchanged(before,after,skip=()):
    if any(name not in after or value!=after[name] for name,value in before.items() if name not in skip):
        raise RuntimeError("restored_data_changed")


def catalog_ok(value):
    expected={"standard":(5,[9000,15000,29000,49000,69000,119000,239000]),
              "family":(10,[18000,30000,49000,69000,89000,159000,319000])}
    plans={r["code"]:r["key_limit"] for r in value["plans"]}
    wanted={(p,d):(a,"RUB") for p,(limit,amounts) in expected.items() for d,a in zip([7,14,30,60,90,180,360],amounts)}
    prices={(r["plan_code"],r["days"]):(r["amount_minor"],r["currency"]) for r in value["prices"]}
    return plans=={p:v[0] for p,v in expected.items()} and prices==wanted and len(value["prices"])==14 and all(value["schema"].values())


class Rehearsal:
    def __init__(self):
        self.check=load_preflight()
        self.manifest=json.loads(self.check.MANIFEST.read_text())
        if self.manifest["targetRevision"]!=TARGET:raise RuntimeError("target_mismatch")
        self.identity=secrets.token_hex(8)
        self.name="abysscore-drill028-"+self.identity
        self.volume=self.name+"-db"
        self.folder=None;self.created_container=False;self.created_volume=False
        self.state={"status":"running","phase":"preflight","targetRevision":TARGET}

    def phase(self,name):
        self.state["phase"]=name
        private_write(STATUS,json.dumps(self.state,indent=2).encode())
        print("REHEARSAL_028: "+name,flush=True)

    def call(self,args,*,input=None,stdin=None,stdout=None,timeout=60,env=None):
        with open(self.folder/"operation.log","ab") if self.folder else open(os.devnull,"ab") as log:
            result=subprocess.run(args,input=input,stdin=stdin,stdout=stdout or subprocess.PIPE,stderr=log,timeout=timeout,env=env)
            if result.returncode:raise RuntimeError("operation_failed")
            return result.stdout

    def inspect(self,name,kind="container"):
        args=["docker","inspect",name] if kind=="container" else ["docker",kind,"inspect",name]
        return json.loads(self.call(args))[0]

    def preflight(self):
        self.phase("preflight")
        if not self.check.inspect_server(self.manifest).get("readyForRehearsal"):raise RuntimeError("preflight_not_ready")
        api=self.inspect("backend-api-1")
        self.live_api=api["Id"]
        args=["docker","compose","--project-name","backend","--project-directory",str(self.check.LIVE),
              "--env-file",str(self.check.LIVE/".env"),"-f",str(self.check.LIVE/"compose.yaml"),
              "-f",str(self.check.LIVE/"compose.server-pro.yaml"),"ps","--quiet","db"]
        self.live_db=self.call(args).decode().strip()
        db=self.inspect(self.live_db)
        self.live_db=db["Id"]
        self.pg_image=db["Image"]
        if not db["State"]["Running"]:raise RuntimeError("live_database_not_running")
        if ROOT.is_symlink():raise RuntimeError("unsafe_backup_root")
        ROOT.mkdir(mode=0o700,exist_ok=True)
        self.folder=ROOT/(datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")+"-"+self.identity)
        self.folder.mkdir(mode=0o700)
        self.state["backupPath"]=str(self.folder)
        private_write(self.folder/"operation.log",b"")

    def backup(self):
        self.phase("backup")
        for name in list(self.manifest["baseline"])+[".env"]:
            source=self.check.LIVE/name
            if source.is_symlink():raise RuntimeError("source_changed")
            data=source.read_bytes()
            if name in self.manifest["baseline"] and self.check.git_blob(data)!=self.manifest["baseline"][name]:raise RuntimeError("source_changed")
            private_write(self.folder/"original"/name,data)
        dump=self.folder/"database-before.dump"
        with open(dump,"xb") as target:
            self.call(["docker","exec",self.live_db,"sh","-c",
              'PGPASSWORD="$POSTGRES_PASSWORD" exec pg_dump --no-password --format=custom -U "$POSTGRES_USER" -d "$POSTGRES_DB"'],
              stdout=target,timeout=300)
        if not dump.stat().st_size:raise RuntimeError("empty_backup")
        self.state["dumpSha256"]=hashlib.sha256(dump.read_bytes()).hexdigest()

    def candidate(self):
        self.phase("prepare_candidate")
        url="https://codeload.github.com/mcdimasik31/abysscore/tar.gz/"+TARGET
        with urllib.request.urlopen(url,timeout=60) as response:data=response.read(40*1024**2+1)
        if len(data)>40*1024**2:raise RuntimeError("archive_too_large")
        folder=self.folder/"candidate"
        extract_candidate(data,folder,self.manifest["target"],self.check.git_blob)
        self.image="abysscore-server-pro-028:"+self.identity
        self.phase("build_candidate")
        build_file=self.folder/"build.compose.json"
        private_write(build_file,json.dumps({"services":{"candidate":{"image":self.image,
            "build":{"context":str(folder),"labels":{LABEL:self.identity}}}}}).encode())
        build_env={**os.environ,"DOCKER_BUILDKIT":"1","COMPOSE_BAKE":"false"}
        with open(self.folder/"operation.log","ab") as output:
            self.call(["docker","compose","--project-name",self.name,"-f",str(build_file),"build","candidate"],
                stdout=output,timeout=900,env=build_env)
        self.state["candidateImageId"]=self.inspect(self.image,"image")["Id"]

    def clone(self):
        self.phase("restore_isolated_database")
        password=secrets.token_hex(32)
        private_write(self.folder/"clone.env",("POSTGRES_USER=abysscore_rehearsal\nPOSTGRES_DB=abysscore_rehearsal\nPOSTGRES_PASSWORD="+password+"\n").encode())
        private_write(self.folder/"migration.env",("DATABASE_URL=postgresql://abysscore_rehearsal:"+password+"@127.0.0.1:5432/abysscore_rehearsal\n").encode())
        self.created_volume=True
        self.call(["docker","volume","create","--label",LABEL+"="+self.identity,self.volume])
        # Mark intent first so partially successful Docker invocations are cleaned up too.
        self.created_container=True
        self.call(["docker","run","-d","--name",self.name,"--label",LABEL+"="+self.identity,
          "--network","none","--memory","384m","--cpus","0.5","--pids-limit","128",
          "--env-file",str(self.folder/"clone.env"),"--mount","type=volume,source="+self.volume+",target=/var/lib/postgresql/data",
          self.pg_image])
        deadline=time.monotonic()+90
        while True:
            result=subprocess.run(["docker","exec",self.name,"pg_isready","-h","127.0.0.1","-U","abysscore_rehearsal","-d","abysscore_rehearsal"],capture_output=True,timeout=10)
            if result.returncode==0:break
            if time.monotonic()>deadline:raise RuntimeError("clone_not_ready")
            time.sleep(1)
        info=self.inspect(self.name)
        if info["HostConfig"]["NetworkMode"]!="none" or info["HostConfig"].get("PortBindings"):
            raise RuntimeError("clone_not_isolated")
        with open(self.folder/"database-before.dump","rb") as source:
            self.call(["docker","exec","-i",self.name,"sh","-c",
             'PGPASSWORD="$POSTGRES_PASSWORD" exec pg_restore --no-password --exit-on-error --no-owner --no-privileges -U "$POSTGRES_USER" -d "$POSTGRES_DB"'],
             stdin=source,timeout=300)

    def node(self,code,projection=None):
        return json.loads(self.call(["docker","run","--rm","-i","--name",self.name+"-worker","--label",LABEL+"="+self.identity,"--network","container:"+self.name,
          "--memory","320m","--cpus","0.5","--pids-limit","128","--env-file",str(self.folder/"migration.env"),
          self.image,"node","--input-type=module","-e",code],
          input=json.dumps(projection).encode(),timeout=300))

    def migrations(self):
        self.phase("inventory_restored_database")
        before=self.node(INVENTORY)
        private_write(self.folder/"inventory-before.json",json.dumps(before).encode())
        for number in (1,2):
            self.phase("migration_pass_"+str(number))
            self.call(["docker","run","--rm","--name",self.name+"-worker","--label",LABEL+"="+self.identity,"--network","container:"+self.name,"--memory","320m","--cpus","0.5",
              "--pids-limit","128","--env-file",str(self.folder/"migration.env"),self.image,"node","src/migrate.js"],timeout=300)
            preserved=self.node(INVENTORY,before["columns"])
            unchanged(before["fingerprints"],preserved["fingerprints"])
            full=self.node(INVENTORY)
            if not catalog_ok(full):raise RuntimeError("catalog_or_schema_failed")
            if number==1:first=full
            else:
                if set(first["fingerprints"])!=set(full["fingerprints"]):raise RuntimeError("repeat_changed_tables")
                unchanged(first["fingerprints"],full["fingerprints"])
            private_write(self.folder/("inventory-after-"+str(number)+".json"),json.dumps(full).encode())
        if self.inspect("backend-api-1")["Id"]!=self.live_api or self.inspect(self.live_db)["Id"]!=self.live_db:
            raise RuntimeError("live_container_changed")
        self.state.update(backupRestored=True,migrationPasses=2,originalDataPreserved=True,catalogVerified=True,awgProfileSchemaVerified=True)

    def remove_owned(self,name,kind):
        if kind=="container":
            exists=self.call(["docker","ps","-aq","--filter","name=^/"+name+"$"]).strip()
        else:
            exists=self.call(["docker","volume","ls","-q","--filter","name=^"+name+"$"]).strip()
        if not exists:return
        info=self.inspect(name,kind)
        labels=info.get("Config",{}).get("Labels") if kind=="container" else info.get("Labels")
        if not labels or labels.get(LABEL)!=self.identity:raise RuntimeError("cleanup_ownership_mismatch")
        if kind=="container":
            if info["Id"] in (self.live_api,self.live_db):raise RuntimeError("refusing_live_container")
            self.call(["docker","rm","-f",name])
        else:self.call(["docker","volume","rm",name])

    def cleanup(self):
        self.phase("cleanup_isolated_database")
        failures=[]
        resources=[]
        if self.created_container:resources.extend([(self.name+"-worker","container"),(self.name,"container")])
        if self.created_volume:resources.append((self.volume,"volume"))
        for name,kind in resources:
            try:self.remove_owned(name,kind)
            except Exception:failures.append(name)
        if failures:raise RuntimeError("cleanup_requires_review")

    def execute(self):
        failure=None
        try:
            self.preflight();self.backup();self.candidate();self.clone();self.migrations()
        except Exception as error:
            self.state["failedPhase"]=self.state.get("phase")
            failure=type(error).__name__+":"+str(error) if isinstance(error,RuntimeError) else type(error).__name__
        try:self.cleanup()
        except Exception:failure="cleanup_requires_review"
        self.state.update(status="passed" if failure is None else "failed",liveDatabaseMigrated=False)
        if failure:self.state["reason"]=failure
        self.phase(self.state["status"])
        return 0 if failure is None else 1


def prepare_retry(state,check,manifest,root=ROOT):
    if (state.get("status")!="failed" or state.get("liveDatabaseMigrated") is not False or
        state.get("targetRevision")!=TARGET or state.get("candidateImageId") or
        state.get("reason")!="RuntimeError:operation_failed" or
        state.get("failedPhase") not in (None,"build_candidate")):
        raise RuntimeError("retry_requires_review")
    folder=Path(state.get("backupPath",""))
    if root.is_symlink() or folder.is_symlink() or folder.resolve().parent!=root.resolve():
        raise RuntimeError("unsafe_retry_path")
    dump=folder/"database-before.dump"
    if dump.is_symlink():raise RuntimeError("unsafe_retry_dump")
    with open(dump,"rb") as stream:
        digest=hashlib.file_digest(stream,"sha256").hexdigest()
    if digest!=state.get("dumpSha256"):raise RuntimeError("retry_dump_changed")
    identity=folder.name.rsplit("-",1)[-1]
    if len(identity)!=16 or any(c not in "0123456789abcdef" for c in identity):raise RuntimeError("invalid_retry_identity")
    for args in (["docker","ps","-aq","--filter","label="+LABEL+"="+identity],
                 ["docker","volume","ls","-q","--filter","label="+LABEL+"="+identity]):
        if check.command(args).strip():raise RuntimeError("retry_resources_require_review")
    if not check.inspect_server(manifest).get("readyForRehearsal"):raise RuntimeError("retry_preflight_not_ready")
    archive=folder/("status-before-retry-"+secrets.token_hex(8)+".json")
    private_write(archive,json.dumps(state,indent=2).encode())
    return archive


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    modes=parser.add_mutually_exclusive_group(required=True);modes.add_argument("--run",action="store_true");modes.add_argument("--status",action="store_true");modes.add_argument("--retry-build",action="store_true")
    args=parser.parse_args()
    if os.name!="posix" or os.geteuid()!=0:print("Run on the VPS through SSH as root.");return 2
    os.umask(0o077)
    if args.status:
        print(STATUS.read_text() if STATUS.is_file() and not STATUS.is_symlink() else '{"status":"not_started"}');return 0
    import fcntl
    lock=os.open("/run/abysscore-email-install.lock",os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    try:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if args.retry_build:
            if STATUS.is_symlink() or not STATUS.is_file():raise RuntimeError("retry_status_missing")
            check=load_preflight()
            prepare_retry(json.loads(STATUS.read_text()),check,json.loads(check.MANIFEST.read_text()))
        elif STATUS.exists() or STATUS.is_symlink():
            print("Existing rehearsal status found; inspect --status before retry.");return 2
        def stop(*_):raise RuntimeError("interrupted")
        signal.signal(signal.SIGTERM,stop)
        return Rehearsal().execute()
    finally:os.close(lock)


if __name__=="__main__":
    raise SystemExit(main())
