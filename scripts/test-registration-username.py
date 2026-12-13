#!/usr/bin/env python3
import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace
import unittest

spec=importlib.util.spec_from_file_location("username_check",Path(__file__).with_name("check-registration-username.py"))
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)


class UsernameCheckTests(unittest.TestCase):
    def test_existing_account_without_exposing_email(self):
        def fake(args,**kw):
            self.assertEqual(args[:5],["docker","exec","-i","backend-api-1","node"])
            self.assertEqual(json.loads(kw["input"]),{"username":"dimasik31"})
            self.assertIn("WHERE username=$1",args[-1])
            return SimpleNamespace(returncode=0,stdout=json.dumps({
                "usernameTaken":True,"emailAttached":True,"emailVerified":False,"disabled":False,
                "email":"private@example.test","password":"never-include"}))
        value=module.inspect_username(" Dimasik31 ",fake)
        self.assertEqual(value,{"usernameTaken":True,"emailAttached":True,"emailVerified":False,"disabled":False})
        self.assertNotIn("private",json.dumps(value))
        self.assertNotIn("password",json.dumps(value))

    def test_unused_username(self):
        self.assertEqual(module.inspect_username("new_user",lambda *a,**k:
            SimpleNamespace(returncode=0,stdout='{"usernameTaken":false}')),{"usernameTaken":False})

    def test_invalid_input_never_reaches_docker(self):
        def forbidden(*a,**k):self.fail("Invalid username reached Docker")
        for value in ("x","u';DROP TABLE accounts;--","name@example.test","a"*33):
            with self.subTest(value=value),self.assertRaises(ValueError):module.inspect_username(value,forbidden)

    def test_failures_do_not_expose_database_errors(self):
        with self.assertRaisesRegex(RuntimeError,"^Account check failed; no data changed.$"):
            module.inspect_username("user",lambda *a,**k:SimpleNamespace(returncode=1,stdout="private"))
        for raw in ('{}','{"usernameTaken":"true"}','null'):
            with self.assertRaises(ValueError):
                module.inspect_username("user",lambda *a,**k:SimpleNamespace(returncode=0,stdout=raw))


if __name__=="__main__":
    unittest.main()
