#!/usr/bin/env python3
import copy
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec=importlib.util.spec_from_file_location("activation",Path(__file__).with_name("activate-server-pro-email.py"))
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)


class ActivationTests(unittest.TestCase):
    def test_pinned_helper(self):
        self.assertTrue(module.helper().BUILD_SOURCE)

    def test_policy_changes_only_approved_minimum(self):
        old=b"valid = Array.from(value).length >= 12 && Buffer.byteLength(value, 'utf8') <= 256;"
        new=module.password_source(old)
        self.assertEqual(new,b"valid = Array.from(value).length >= 8 && Buffer.byteLength(value, 'utf8') <= 256;")
        for value in (b"unknown",old+old,new):
            with self.assertRaises(ValueError):module.password_source(value)

    def test_environment_preserves_other_security_settings(self):
        base=module.helper()
        values={"SMTP_HOST":"smtp.gmail.com","SMTP_PORT":"465","SMTP_USER":"example@gmail.com",
                "SMTP_FROM":"example@gmail.com","SMTP_PASSWORD":"a"*16,"EMAIL_CODE_SECRET":"b"*64}
        old=b"MFA_ENCRYPTION_KEY=original\nPOSTGRES_PASSWORD=original\nABYSSCORE_EMAIL_REGISTRATION=false\n"
        new=module.enabled_environment(old,values,base.merge_environment)
        self.assertTrue(new.startswith(b"MFA_ENCRYPTION_KEY=original\nPOSTGRES_PASSWORD=original\n"))
        self.assertEqual(new.count(b"ABYSSCORE_EMAIL_REGISTRATION=true\n"),1)
        self.assertNotIn(b"ABYSSCORE_EMAIL_REGISTRATION=false",new)

    def operation(self):
        base=module.helper()
        cls=module.activation(base)
        ops=cls.__new__(cls)
        ops.phase=lambda _:None
        ops.before={"services":{"api":{"environment":{"ABYSSCORE_EMAIL_REGISTRATION":"false","MFA":"kept"},
                                      "ports":["127.0.0.1:18080:8080"]},"db":{"image":"postgres:17-alpine"}}}
        desired=copy.deepcopy(ops.before)
        desired["services"]["api"]["environment"]["ABYSSCORE_EMAIL_REGISTRATION"]="true"
        ops.model=lambda:desired
        return base,ops,desired

    def test_activation_plan_rejects_unrelated_changes(self):
        base,ops,desired=self.operation()
        ops.verify_plan()
        for kind in ("mfa","db","port","flag"):
            altered=copy.deepcopy(desired)
            if kind=="mfa":altered["services"]["api"]["environment"]["MFA"]="lost"
            elif kind=="db":altered["services"]["db"]["image"]="other"
            elif kind=="port":altered["services"]["api"]["ports"]=[]
            else:altered["services"]["api"]["environment"]["ABYSSCORE_EMAIL_REGISTRATION"]="false"
            ops.model=lambda:altered
            with self.subTest(kind=kind),self.assertRaises(base.InstallError):ops.verify_plan()

    def test_build_only_api_and_schema_is_read_only(self):
        base,ops,_=self.operation()
        calls=[]
        ops.compose=["docker","compose"];ops.db_id="db-id"
        ops.call=lambda args,*a,**k:calls.append(args) or b"t"
        ops.build();ops.migrate()
        self.assertEqual(calls[0],["docker","compose","build","api"])
        self.assertEqual(calls[1][:4],["docker","exec","db-id","sh"])
        self.assertIn("SELECT",calls[1][-1])
        self.assertNotIn("migrate",calls[0])
        ops.call=lambda *a,**k:b"f"
        with self.assertRaises(base.InstallError):ops.migrate()

    def test_stage_changes_only_security_and_environment(self):
        base,ops,_=self.operation()
        with tempfile.TemporaryDirectory() as folder,patch.object(base,"LIVE",Path(folder)):
            (Path(folder)/"src").mkdir()
            (Path(folder)/"src"/"app.js").write_bytes(b"untouched")
            ops.security=b"approved policy";ops.new_env=b"approved env"
            ops.records={"src/security.js":{"mode":0o644}}
            ops.stage()
            self.assertEqual((Path(folder)/"src"/"security.js").read_bytes(),b"approved policy")
            self.assertEqual((Path(folder)/".env").read_bytes(),b"approved env")
            self.assertEqual((Path(folder)/"src"/"app.js").read_bytes(),b"untouched")


if __name__=="__main__":
    unittest.main()
