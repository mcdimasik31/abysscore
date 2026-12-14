#!/usr/bin/env python3
import copy
import hashlib
from unittest.mock import patch
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

spec=importlib.util.spec_from_file_location("preflight",Path(__file__).with_name("check-server-pro-028.py"))
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)


class PreflightTests(unittest.TestCase):
    def report(self):
        return {"source":{"matchesBaseline":True},"compose":{"matchesKnownInvocation":True,"health":"healthy"},
          "privateEnvironment":True,"environmentMatchesContainer":True,"internalHealthy":True,"publicTlsReachable":True,
          "runtime":{"runtimeMismatches":[],"emailEnabled":True,"smtpConfigured":True,"mfaKeyConfigured":True,
            "schema":{"email":True,"catalog":True,"lifetime":True,"key_version":True,"invitations":True,"awg_profiles":False,"database_bytes":"10000"}},
          "diskFreeBytes":8*1024**3,"managedAwg":{"identityMatches":True,"healthy":True,"empty":True,"privateFilesUnchanged":True}}

    def test_only_known_healthy_schema_may_continue(self):
        good=self.report();self.assertTrue(module.assess(good))
        for field in ("privateEnvironment","environmentMatchesContainer","internalHealthy","publicTlsReachable"):
            report=copy.deepcopy(good);report[field]=False
            with self.subTest(field=field):self.assertFalse(module.assess(report))
        for field in ("catalog","lifetime","key_version","invitations"):
            report=copy.deepcopy(good);report["runtime"]["schema"][field]=False
            with self.subTest(field=field):self.assertFalse(module.assess(report))
        for field in ("emailEnabled","smtpConfigured","mfaKeyConfigured"):
            report=copy.deepcopy(good);report["runtime"][field]=False
            self.assertFalse(module.assess(report))
        report=copy.deepcopy(good);report["runtime"]["runtimeMismatches"]=["src/app.js"]
        self.assertFalse(module.assess(report))

    def test_awg_and_existing_schema_fail_closed(self):
        for field in ("identityMatches","healthy","empty","privateFilesUnchanged"):
            value=self.report();value["managedAwg"][field]=False
            self.assertFalse(module.assess(value))
        value=self.report();value["runtime"]["schema"]["awg_profiles"]=True
        self.assertFalse(module.assess(value))


    @unittest.skipUnless(os.name=="posix","POSIX private files")
    def test_managed_node_ownership_and_file_hashes_are_checked_before_engine_access(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);root.chmod(0o700);state_path=root/"state.json"
            files={}
            for name in ("entrypoint.sh","engine.conf","profile.json"):
                path=root/name;path.write_bytes(b"synthetic fixture");path.chmod(0o600)
                files[name]=hashlib.sha256(path.read_bytes()).hexdigest()
            pub="fixture-public-key"
            state={"status":"installed","container":"abysscore-awg-managed","interface":"abyssawg0",
                "port":41113,"pool":"10.77.0.0/24","endpoint":"89.127.210.211","containerId":"owned",
                "imageId":"image","owner":"a"*32,"fileHashes":files,"serverPublicKey":pub,
                "serverKeyFingerprint":"sha256:"+hashlib.sha256(pub.encode()).hexdigest()[:20],
                "legacyPeerCount":4,"apiRegistered":False,"customerProvisioningEnabled":False}
            state_path.write_text(json.dumps(state));state_path.chmod(0o600)
            info={"Name":"/abysscore-awg-managed","Id":"owned","Image":"image",
                "Config":{"Labels":{"app.abysscore.managed-awg":"a"*32}},
                "HostConfig":{"NetworkMode":"bridge","Privileged":False,
                    "PortBindings":{"41113/udp":[{"HostIp":"89.127.210.211","HostPort":"41113"}]}},
                "State":{"Running":True,"Health":{"Status":"healthy"}}}
            def command(args):
                if args[:2]==["docker","inspect"]:return json.dumps([info])
                if args[-1]=="public-key":return pub
                if args[-1]=="peers":return ""
                return ""
            # CI fixtures belong to the unprivileged runner; production still requires UID 0.
            private=lambda p:p.is_file() and not p.is_symlink() and (p.stat().st_mode&0o077)==0
            with patch.object(module,"private_file",side_effect=private),patch.object(module,"command",side_effect=command) as call:
                result=module.managed_awg_report(root,state_path)
                self.assertTrue(result["identityMatches"] and result["privateFilesUnchanged"] and result["empty"])
                self.assertNotIn(pub,json.dumps(result))
                info["Config"]["Labels"]["app.abysscore.managed-awg"]="foreign";call.reset_mock()
                with self.assertRaisesRegex(RuntimeError,"identity"):module.managed_awg_report(root,state_path)
                self.assertEqual(call.call_count,1)
                info["Config"]["Labels"]["app.abysscore.managed-awg"]="a"*32
                (root/"engine.conf").write_bytes(b"changed");call.reset_mock()
                with self.assertRaisesRegex(RuntimeError,"files_changed"):module.managed_awg_report(root,state_path)
                self.assertEqual(call.call_count,1)

    def test_disk_reserve_scales_with_database(self):
        report=self.report();report["diskFreeBytes"]=3*1024**3
        self.assertFalse(module.assess(report))
        report=self.report();report["runtime"]["schema"]["database_bytes"]=str(3*1024**3)
        self.assertFalse(module.assess(report))

    def test_env_requires_reproducibility_but_accepts_image_defaults(self):
        self.assertTrue(module.environment_matches({"DB":"private"},{"DB":"private","NODE_VERSION":"24"},{"NODE_VERSION":"24"}))
        self.assertFalse(module.environment_matches({"DB":"old"},{"DB":"private"},{}))
        self.assertFalse(module.environment_matches({},{"HIDDEN":"private"},{}))

    def test_source_hashes_normalize_only_line_endings_and_detect_extras(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);(root/"src").mkdir();file=root/"src/a.js";file.write_bytes(b"a\r\n")
            expected={"src/a.js":module.git_blob(b"a\n")}
            self.assertTrue(module.source_report(root,expected)["matchesBaseline"])
            (root/"src/new.js").write_bytes(b"unreviewed")
            self.assertEqual(module.source_report(root,expected)["unexpected"],["src/new.js"])
            file.write_bytes(b"changed")
            self.assertEqual(module.source_report(root,expected)["differentOrMissing"],["src/a.js"])

    @unittest.skipUnless(os.name=="posix","POSIX links")
    def test_source_symlink_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);(root/"src").mkdir();(root/"other").write_bytes(b"secret")
            (root/"src/a.js").symlink_to(root/"other")
            self.assertFalse(module.source_report(root,{"src/a.js":module.git_blob(b"secret")})["matchesBaseline"])

    def test_compose_only_accepts_known_project_and_configuration(self):
        root=Path("/opt/abysscore/backend")
        labels={"com.docker.compose.project":"backend","com.docker.compose.project.working_dir":str(root),
         "com.docker.compose.project.config_files":str(root/"compose.yaml")+","+str(root/"compose.server-pro.yaml"),
         "com.docker.compose.project.environment_file":str(root/".env")}
        info={"Config":{"Labels":labels},"State":{"Running":True,"Health":{"Status":"healthy"}}}
        self.assertTrue(module.compose_report(info,root)["matchesKnownInvocation"])
        labels["com.docker.compose.project.environment_file"]="/unknown.env"
        self.assertFalse(module.compose_report(info,root)["matchesKnownInvocation"])

    def test_runtime_js_compiles_and_matches_python_hash(self):
        with tempfile.TemporaryDirectory() as folder:
            Path(folder,"probe.txt").write_bytes(b"abc\r\n")
            expected={"probe.txt":module.git_blob(b"abc\n")}
            program=module.runtime_program(expected)
            syntax=subprocess.run(["node","--check","--input-type=module"],input=program,text=True,capture_output=True)
            self.assertEqual(syntax.returncode,0,syntax.stderr)
            # Exercise the actual same byte normalization/hash in Node without touching any DB.
            prefix=program.split("const pool=")[0].replace("import pg from 'pg';","")
            run=subprocess.run(["node","--input-type=module","-e",prefix+"console.log(JSON.stringify(mismatches));"],
                cwd=folder,capture_output=True,text=True,check=True)
            self.assertEqual(json.loads(run.stdout),[])
            self.assertIn("BEGIN READ ONLY",program)
            self.assertNotIn("process.env.SMTP_PASSWORD)",program)

    def test_manifest_target_and_catalog_are_pinned(self):
        manifest=json.loads(Path(__file__).with_name("server-pro-028-manifest.json").read_text())
        self.assertEqual(manifest["targetRevision"],"afb74466d84c79ce46b2ed55a73c36a28160d074")
        self.assertNotIn("db/028_awg_profiles.sql",manifest["baseline"])
        self.assertIn("db/028_awg_profiles.sql",manifest["target"])
        for name in ("Dockerfile","compose.yaml","compose.server-pro.yaml","package-lock.json"):
            self.assertEqual(manifest["baseline"][name],manifest["target"][name])


if __name__=="__main__":
    unittest.main()
