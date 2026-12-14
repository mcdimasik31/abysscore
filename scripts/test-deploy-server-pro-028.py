#!/usr/bin/env python3
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock,patch

spec=importlib.util.spec_from_file_location("deploy",Path(__file__).with_name("deploy-server-pro-028.py"))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class Operations:
    steps=("preflight","stop_api","backup","rehearse_fresh_backup","stage","migrate_live","activate","verify")
    def __init__(self,fail=None):
        self.fail=fail;self.events=[];self.state={}
    def __getattr__(self,name):
        if name not in self.steps+("cleanup","hold_api","restore_sources","resume_original_api"):raise AttributeError(name)
        def run():
            self.state["phase"]=name;self.events.append(name)
            if name==self.fail:raise RuntimeError(name+"_failed")
        return run
    def finish(self,status):self.status=status

class DeploymentTests(unittest.TestCase):
    def test_pinned_helper(self):
        self.assertEqual(m.helper().TARGET,m.TARGET)

    def test_only_exact_successful_awg_rehearsal_can_deploy(self):
        value={"status":"passed","targetRevision":m.TARGET,"liveDatabaseMigrated":False,"migrationPasses":2,
            "backupRestored":True,"originalDataPreserved":True,"catalogVerified":True,"awgProfileSchemaVerified":True}
        m.require_rehearsal(value)
        for patch in ({"status":"running"},{"targetRevision":"other"},{"liveDatabaseMigrated":True},
                {"migrationPasses":1},{"backupRestored":False},{"originalDataPreserved":False},
                {"catalogVerified":False},{"awgProfileSchemaVerified":False}):
            with self.assertRaises(RuntimeError):m.require_rehearsal({**value,**patch})

    def test_migration_preserves_every_original_table_including_catalog(self):
        base=m.helper();cls=m.deployment(base);ops=cls.__new__(cls)
        ops.state={};ops.phase=Mock();ops.live_before={"columns":{"accounts":["id"]},"fingerprints":{"accounts":{"count":1,"digest":"before"},"vpn_prices":{"count":14,"digest":"original"}}}
        ops.live_worker=Mock(return_value=m.MARKER);ops.folder=Path("/synthetic-fixture")
        after={"fingerprints":{**ops.live_before["fingerprints"],"vpn_prices":{"count":14,"digest":"changed"}}}
        ops.live_inventory=Mock(return_value=after)
        with self.assertRaisesRegex(RuntimeError,"restored_data_changed"):ops.migrate_live()
        self.assertTrue(ops.state["liveDatabaseMigrated"])
        self.assertEqual(ops.live_inventory.call_args.args,(ops.live_before["columns"],))

    def test_successful_order(self):
        ops=Operations();self.assertEqual(m.execute(ops),0)
        self.assertEqual(ops.events,list(ops.steps))
        self.assertEqual(ops.status,"installed")

    def test_before_migration_restores_original_api(self):
        for step in Operations.steps[:5]:
            with self.subTest(step=step):
                ops=Operations(step);self.assertEqual(m.execute(ops),1)
                self.assertNotIn("hold_api",ops.events)
                self.assertEqual("resume_original_api" in ops.events,step!="preflight")
                self.assertNotIn("activate",ops.events)
                self.assertFalse(ops.state["migrationMayHaveCommitted"])

    def test_after_possible_commit_never_uses_old_api_or_restores_dump(self):
        for step in ("migrate_live","activate","verify"):
            with self.subTest(step=step):
                ops=Operations(step);m.execute(ops)
                self.assertIn("hold_api",ops.events)
                self.assertNotIn("resume_original_api",ops.events)
                self.assertNotIn("restore_sources",ops.events)
                self.assertEqual(ops.status,"needs_review_api_stopped")

    def test_cleanup_failure_cannot_skip_stopping_api_after_possible_commit(self):
        ops=Operations("verify");ops.cleanup=Mock(side_effect=RuntimeError("cleanup_failed"))
        self.assertEqual(m.execute(ops),1)
        self.assertIn("hold_api",ops.events);self.assertNotIn("resume_original_api",ops.events)
        self.assertEqual(ops.status,"needs_review_api_stopped")
        self.assertTrue(ops.state["cleanupRequiresReview"])

    def test_cleanup_failure_still_restores_original_api_before_migration(self):
        ops=Operations("backup");ops.cleanup=Mock(side_effect=RuntimeError("cleanup_failed"))
        self.assertEqual(m.execute(ops),1)
        self.assertIn("resume_original_api",ops.events);self.assertNotIn("migrate_live",ops.events)
        self.assertEqual(ops.status,"needs_operator_review")
        self.assertTrue(ops.state["cleanupRequiresReview"])

    def test_schema_or_source_verification_cannot_start_migration(self):
        ops=Operations("rehearse_fresh_backup");m.execute(ops)
        self.assertNotIn("migrate_live",ops.events)
        self.assertEqual(ops.status,"aborted_original_api_restored")

    def test_database_url_is_redirected_only_to_same_db_namespace(self):
        self.assertEqual(m.localhost_url("postgresql://user:secret@db:5432/database"),
            "postgresql://user:secret@127.0.0.1:5432/database")
        for value in ("postgresql://user:secret@other:5432/database","postgresql://db:5432/db","http://db:5432/db"):
            with self.assertRaises(RuntimeError):m.localhost_url(value)

    def test_verification_requires_unchanged_sources_environment_and_both_vpn_nodes(self):
        base=m.helper();cls=m.deployment(base)
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);(root/".env").write_bytes(b"fixture=private")
            report={"identityMatches":True,"empty":True,"healthy":True,"legacyPreserved":True}
            for fault in (None,"environment","source","awg"):
                ops=cls.__new__(cls);ops.image="candidate";ops.phase=Mock();ops.state={}
                ops.live_db="database";ops.original_env=b"fixture=private";ops.manifest={"target":{}}
                ops.before={"services":{"api":{"environment":{}}}};ops.awg_before=report
                ops.inspect=Mock(side_effect=lambda name,kind="container":
                    {"Image":"candidate"} if name=="backend-api-1" else {"State":{"Running":True}})
                from types import SimpleNamespace
                ops.check=SimpleNamespace(LIVE=root,source_report=Mock(return_value={"matchesBaseline":fault!="source"}),
                    env_map=Mock(return_value={}),environment_matches=Mock(return_value=True),public_ready=Mock(return_value=True),
                    managed_awg_report=Mock(return_value={**report,**({"empty":False} if fault=="awg" else {})}))
                (root/".env").write_bytes(b"changed" if fault=="environment" else b"fixture=private")
                response=Mock();response.status=200;response.read.return_value=b'{"status":"ok"}'
                response.__enter__=Mock(return_value=response);response.__exit__=Mock(return_value=False)
                with patch.object(m.urllib.request,"urlopen",return_value=response):
                    if fault:
                        with self.assertRaises(RuntimeError):ops.verify()
                        self.assertNotIn("apiHealthy",ops.state)
                    else:
                        ops.verify();self.assertTrue(ops.state["managedAwgUnchanged"])
                        self.assertFalse(ops.state["customerProvisioningEnabled"])

    def test_activation_retags_both_services_and_restarts_only_api(self):
        base=m.helper();cls=m.deployment(base);ops=cls.__new__(cls)
        ops.image="sha256:verified";ops.compose=["docker","compose"];ops.call=Mock();ops.phase=Mock()
        ops.activate()
        args=[c.args[0] for c in ops.call.call_args_list]
        self.assertEqual(args[:2],[["docker","image","tag","sha256:verified","backend-api"],
                                  ["docker","image","tag","sha256:verified","backend-migrate"]])
        self.assertEqual(args[-1][-1],"api");self.assertIn("--no-deps",args[-1]);self.assertIn("--no-build",args[-1])

if __name__=="__main__":unittest.main()
