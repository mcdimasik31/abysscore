#!/usr/bin/env python3
import copy
import hashlib
import importlib.util
from pathlib import Path
import tempfile
import unittest
from types import SimpleNamespace

spec=importlib.util.spec_from_file_location("policy",Path(__file__).with_name("configure-server-pro-admin-policy.py"))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class Fake:
    def __init__(self, fail=None, already=False):
        self.fail=fail;self.already=already;self.dirty=False;self.calls=[]
    def step(self,name):
        self.calls.append(name)
        if self.fail==name:raise m.Failure("fixture_failure")
    def preflight(self):self.step("preflight")
    def backup(self):self.step("backup")
    def stage(self):self.dirty=True;self.step("stage")
    def validate(self):self.step("validate")
    def restart(self):self.step("restart")
    def verify(self):self.step("verify")
    def rollback(self):self.step("rollback")
    def finish(self,status,failure=None):
        self.calls.append(status);return {"status":status,"reason":failure}

class PolicyTests(unittest.TestCase):
    def model(self):
        return {"services":{"api":{"image":"reviewed-api","ports":["127.0.0.1:18080:8080"],
            "environment":{"ABYSSCORE_PASSWORD_ONLY":"false","ABYSSCORE_OPTIONAL_MFA_SETUP":"false","MFA_ENCRYPTION_KEY":"fixture-key","SMTP_PASSWORD":"fixture-mail"}},
            "db":{"image":"postgres:17-alpine","environment":{"POSTGRES_PASSWORD":"fixture-db"}}}}

    def test_reviewed_helper_pin_matches_source(self):
        path=Path(m.__file__).with_name("maintain-server-pro-accounts.py")
        self.assertEqual(hashlib.sha256(path.read_bytes().replace(b"\r\n",b"\n")).hexdigest(),m.HELPER_SHA256)

    def test_patch_preserves_other_bytes_and_removes_duplicate_flags(self):
        old=b"# fixture\nSMTP_PASSWORD='literal $value # example'\nABYSSCORE_PASSWORD_ONLY=false\nexport ABYSSCORE_PASSWORD_ONLY=false\nMFA_ENCRYPTION_KEY=fixture"
        result=m.patched_environment(old)
        self.assertIn(b"SMTP_PASSWORD='literal $value # example'\n",result)
        self.assertIn(b"MFA_ENCRYPTION_KEY=fixture\n",result)
        for key in m.FLAGS:self.assertEqual(result.count((key+"=true\n").encode()),1)
        self.assertNotIn(b"ABYSSCORE_PASSWORD_ONLY=false",result)
        self.assertEqual(m.patched_environment(result),result)

    def test_only_api_policy_flags_may_change(self):
        before=self.model();after=copy.deepcopy(before)
        after["services"]["api"]["environment"].update(m.FLAGS)
        m.same_plan(before,after)
        for service,key,value in [("api","ports",["0.0.0.0:8080:8080"]),("api","image","different"),("db","image","different")]:
            changed=copy.deepcopy(after);changed["services"][service][key]=value
            with self.assertRaises(m.Failure):m.same_plan(before,changed)
        changed=copy.deepcopy(after);changed["services"]["api"]["environment"]["SMTP_PASSWORD"]="changed"
        with self.assertRaises(m.Failure):m.same_plan(before,changed)
        with self.assertRaises(m.Failure):m.same_plan(before,before)

    def test_effective_environment_does_not_allow_lost_secrets(self):
        configured={"MFA_ENCRYPTION_KEY":"fixture","SMTP_PASSWORD":"mail"}
        actual={**configured,"NODE_VERSION":"24"};defaults={"NODE_VERSION":"24"}
        m.effective_environment(configured,actual,defaults)
        for wrong in [{**actual,"SMTP_PASSWORD":"changed"},{**actual,"UNRECORDED":"value"}]:
            with self.assertRaises(m.Failure):m.effective_environment(configured,wrong,defaults)

    def test_success_and_idempotent_path(self):
        ops=Fake()
        self.assertEqual(m.execute(ops)["status"],"installed")
        self.assertEqual(ops.calls,["preflight","backup","stage","validate","restart","verify","installed"])
        ops=Fake(already=True)
        self.assertEqual(m.execute(ops)["status"],"already_configured")
        self.assertEqual(ops.calls,["preflight","verify","already_configured"])

    def test_preflight_failure_never_changes_environment(self):
        ops=Fake(fail="preflight")
        self.assertEqual(m.execute(ops)["status"],"failed_before_changes")
        self.assertNotIn("stage",ops.calls);self.assertNotIn("rollback",ops.calls)

    def test_post_write_failures_restore_environment_and_api(self):
        for step in ("stage","validate","restart","verify"):
            ops=Fake(fail=step)
            self.assertEqual(m.execute(ops)["status"],"rolled_back",step)
            self.assertIn("rollback",ops.calls)

    def test_uncertain_rollback_requires_review(self):
        class Broken(Fake):
            def rollback(self):raise m.Failure("rollback_failed")
        self.assertEqual(m.execute(Broken(fail="verify"))["status"],"needs_review")

    def test_restart_only_recreates_api_without_dependencies_or_build(self):
        calls=[]
        base=SimpleNamespace(call=lambda args,**kw:calls.append((args,kw)))
        ops=m.Policy(base);ops.restart()
        args=calls[0][0]
        self.assertEqual(args[-1],"api")
        self.assertIn("--no-deps",args);self.assertIn("--no-build",args)
        self.assertEqual(args[args.index("--pull")+1],"never")
        self.assertNotIn("migrate",args);self.assertNotIn("build",args)
        self.assertTrue(ops.restarted)

    def test_no_secret_error_text(self):
        self.assertEqual(m.reason(RuntimeError("password=fixture@example.invalid")),"operation_failed")
        self.assertEqual(m.reason(m.Failure("runtime_policy_mismatch")),"runtime_policy_mismatch")

if __name__=="__main__":unittest.main()
