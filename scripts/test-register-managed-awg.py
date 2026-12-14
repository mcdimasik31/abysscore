#!/usr/bin/env python3
import copy
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock,patch

spec=importlib.util.spec_from_file_location("registration",Path(__file__).with_name("register-managed-awg.py"))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class Operations:
    def __init__(self,fail=None):
        self.fail=fail;self.attempted=False;self.report={"phase":"test"};self.events=[]
    def __getattr__(self,name):
        if name not in ("preflight","prepare","register","verify","mark_registered"):raise AttributeError(name)
        def run():
            self.events.append(name);self.report["phase"]=name
            if name=="register":self.attempted=True
            if name==self.fail:raise m.Failure("synthetic_failed")
        return run
    def finish(self,state,reason=None):return {"status":state,"reason":reason,**self.report}

class RegistrationTests(unittest.TestCase):
    def state(self):
        return {"containerId":"container","imageId":"sha256:image","owner":"owner","serverPublicKey":"public"}
    def credential(self):
        return {"version":1,"serverId":"e82215d6-2eb8-44c3-985f-c62bb9506737","token":"a"*43,
            "managedContainerId":"container","managedImageId":"sha256:image","managedOwner":"owner",
            "interface":"abyssawg0","publicKey":"public","endpoint":"89.127.210.211","port":41113,
            "pool":"10.77.0","dns":"1.0.0.1","capacity":100}

    def test_helpers_and_job_are_pinned(self):
        self.assertIn("watchdog",m.load_helper().__doc__)
        self.assertIn("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY",m.load_job())

    def test_job_changes_require_reviewed_hash(self):
        with patch.object(Path,"read_bytes",return_value=b"unreviewed"):
            with self.assertRaises(m.Failure):m.load_job()

    def test_credential_is_bound_to_exact_dedicated_node(self):
        value=self.credential();self.assertTrue(m.bind_credential(value,self.state()))
        for key,bad in (("managedContainerId","other"),("managedImageId","other"),("managedOwner","other"),
            ("publicKey","other"),("interface","awg0"),("port",41112),("pool","10.8.1"),("serverId","invalid"),("token","short")):
            with self.subTest(key=key):self.assertFalse(m.bind_credential({**value,key:bad},self.state()))

    def test_success_prepares_credential_before_registration(self):
        ops=Operations();self.assertEqual(m.execute(ops)["status"],"installed")
        self.assertEqual(ops.events,["preflight","prepare","register","verify","mark_registered"])

    def test_preparation_failure_never_changes_database(self):
        for fault in ("preflight","prepare"):
            ops=Operations(fault);self.assertEqual(m.execute(ops)["status"],"failed_before_changes")
            self.assertNotIn("register",ops.events);self.assertNotIn("mark_registered",ops.events)

    def test_uncertain_commit_is_not_deleted_or_credential_rotated(self):
        for fault in ("register","verify","mark_registered"):
            ops=Operations(fault);self.assertEqual(m.execute(ops)["status"],"needs_review")
            self.assertNotIn("rollback",ops.events)
            self.assertNotIn("delete",ops.events)

    def test_exception_details_never_expose_secret(self):
        ops=Operations();ops.preflight=Mock(side_effect=RuntimeError("secret=do-not-output"))
        self.assertNotIn("secret",json.dumps(m.execute(ops)))

    def test_result_requires_disabled_verified_registration(self):
        result={"serverId":self.credential()["serverId"],"created":True,"enabled":False,"provisionEnabled":True,
            "profileEncrypted":True,"profileVerified":True,"credentialMatches":True,"profileHash":"a"*64}
        self.assertTrue(m.valid_result(result,result["serverId"]))
        for key,bad in (("enabled",True),("profileEncrypted",False),("profileVerified",False),
            ("credentialMatches",False),("profileHash","invalid"),("serverId","other"),("created","yes")):
            self.assertFalse(m.valid_result({**result,key:bad},result["serverId"]))
        self.assertFalse(m.valid_result({**result,"token":"must never be output"},result["serverId"]))

    def test_job_transmits_secrets_only_via_stdin(self):
        o=m.Register.__new__(m.Register);o.credential=self.credential();o.state=self.state()
        o.profile={"canary":"profile-secret"};o.api={"Id":"api"};o.job="reviewed-static-code"
        o.m=Mock();reply={"serverId":o.credential["serverId"],"created":False,"enabled":False,
            "provisionEnabled":True,"profileEncrypted":True,"profileVerified":True,"credentialMatches":True,"profileHash":"a"*64}
        o.m.call.return_value=json.dumps(reply).encode()
        self.assertTrue(o.run_job("verify"))
        args=o.m.call.call_args.args[0]
        self.assertNotIn(o.credential["token"]," ".join(args))
        self.assertNotIn("profile-secret"," ".join(args))
        self.assertEqual(json.loads(o.m.call.call_args.kwargs["data"])["token"],o.credential["token"])
        self.assertIn("-i",args)

if __name__=="__main__":unittest.main()
