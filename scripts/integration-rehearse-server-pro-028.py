#!/usr/bin/env python3
"""CI-only synthetic PostgreSQL dump/restore/migration drill using the actual rehearsal methods."""
import importlib.util
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
import time
from types import SimpleNamespace

if os.environ.get("GITHUB_ACTIONS")!="true":raise SystemExit("CI fixture only")
spec=importlib.util.spec_from_file_location("drill",Path(__file__).with_name("rehearse-server-pro-028.py"))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
with tempfile.TemporaryDirectory() as directory:
    root=Path(directory);m.STATUS=root/"status.json"
    o=m.Rehearsal.__new__(m.Rehearsal)
    o.identity=secrets.token_hex(8);source="abysscore-ci-source-"+o.identity
    o.name=source;o.folder=root;o.state={};o.image="abysscore-drill-ci"
    o.created_container=False;o.created_volume=False
    o.live_api="ci-api-not-modified"
    o.check=SimpleNamespace(LIVE=root/"source");o.check.LIVE.mkdir()
    m.private_write(o.check.LIVE/".env",b"CI_FIXTURE_ONLY=true\n");o.manifest=json.loads(Path(__file__).with_name("server-pro-028-manifest.json").read_text());o.manifest["baseline"]={}
    o.check.git_blob=m.load_preflight().git_blob
    password=secrets.token_hex(32)
    m.private_write(root/"source.env",("POSTGRES_USER=abysscore_rehearsal\nPOSTGRES_DB=abysscore_rehearsal\nPOSTGRES_PASSWORD="+password+"\n").encode())
    m.private_write(root/"migration.env",("DATABASE_URL=postgresql://abysscore_rehearsal:"+password+"@127.0.0.1:5432/abysscore_rehearsal\n").encode())
    original_inspect=o.inspect
    o.inspect=lambda name,kind="container": {"Id":o.live_api} if name=="backend-api-1" else original_inspect(name,kind)
    try:
        o.live_db=o.call(["docker","run","-d","--name",source,"--network","none","--memory","384m",
            "--env-file",str(root/"source.env"),"--tmpfs","/var/lib/postgresql/data:rw,size=268435456",
            "postgres:17-alpine"]).decode().strip()
        deadline=time.monotonic()+90
        while subprocess.run(["docker","exec",source,"pg_isready","-h","127.0.0.1","-U","abysscore_rehearsal"],capture_output=True,timeout=10).returncode:
            if time.monotonic()>deadline:raise RuntimeError("fixture_start_failed")
            time.sleep(1)
        prepare="""import fs from 'node:fs';import pg from 'pg';
const pool=new pg.Pool({connectionString:process.env.DATABASE_URL});const db=await pool.connect();
try{await db.query('BEGIN');for(const name of fs.readdirSync('db').filter(x=>/^0[0-2][0-9]_/.test(x)&&Number(x.slice(0,3))<=27).sort())await db.query(fs.readFileSync('db/'+name,'utf8'));
await db.query("INSERT INTO accounts(id,username,password_hash) VALUES('00000000-0000-4000-8000-000000000001','fixture_user','fixture_hash')");
await db.query("INSERT INTO vpn_subscriptions(account_id,plan_code,expires_at) VALUES('00000000-0000-4000-8000-000000000001','family',now()+interval '20 days')");
await db.query('COMMIT');console.log('true')}finally{db.release();await pool.end()}
"""
        o.node(prepare)
        o.pg_image=original_inspect(source)["Image"]
        o.backup()
        os.environ["DOCKER_BUILDKIT"]="0"
        o.candidate()  # Exercise the actual Compose/BuildKit path, not just a prebuilt image.
        o.name="abysscore-drill028-"+o.identity;o.volume=o.name+"-db"
        o.clone();o.migrations()
        assert o.state["backupRestored"] and o.state["originalDataPreserved"]
        assert o.state["migrationPasses"]==2
        print("ISOLATED_RESTORE_AND_MIGRATIONS_OK")
        assert o.state["awgProfileSchemaVerified"] is True
        print("AWG_PROFILE_SCHEMA_VERIFIED")
        # Run the production SQL migration method against this synthetic source only.
        spec2=importlib.util.spec_from_file_location("deploy",Path(__file__).with_name("deploy-server-pro-028.py"))
        deploy=importlib.util.module_from_spec(spec2);spec2.loader.exec_module(deploy)
        prod=deploy.deployment(m).__new__(deploy.deployment(m))
        prod.__dict__.update(o.__dict__)
        m.private_write(root/"live-migration.env",("DATABASE_URL=postgresql://abysscore_rehearsal:"+password+"@127.0.0.1:5432/abysscore_rehearsal\n").encode())
        prod.live_before=prod.live_inventory()
        prod.migrate_live()
        assert prod.state["liveDatabaseMigrated"] is True
        assert m.catalog_ok(prod.live_inventory())
        print("PRODUCTION_AWG_MIGRATOR_ON_SYNTHETIC_SOURCE_OK")
    except Exception:
        # Synthetic CI data only; never used by the VPS entrypoint.
        print((root/"operation.log").read_text(errors="replace")[-16000:])
        print(subprocess.run(["docker","logs",o.name],capture_output=True,text=True).stdout[-8000:])
        raise
    finally:
        if o.name!=source:o.cleanup()
        if getattr(o,"live_db",None):
            info=original_inspect(source)
            assert info["Id"]==o.live_db and info["HostConfig"]["NetworkMode"]=="none"
            o.call(["docker","rm","-f",o.live_db])
