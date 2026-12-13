import copy
import importlib.util
import pathlib
import unittest

spec=importlib.util.spec_from_file_location("verify_compose",pathlib.Path(__file__).with_name("verify-compose.py"))
module=importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

class ComposeChecks(unittest.TestCase):
    def setUp(self):
        password="0123456789abcdef"*4
        mfa="fedcba9876543210"*4
        url="postgresql://abysscore:"+password+"@db:5432/abysscore"
        self.cfg={"services":{
          "db":{"environment":{"POSTGRES_PASSWORD":password,"POSTGRES_USER":"abysscore","POSTGRES_DB":"abysscore"}},
          "api":{"ports":[{"host_ip":"127.0.0.1","target":8080,"protocol":"tcp"}],"environment":{"DATABASE_URL":url,"MFA_ENCRYPTION_KEY":mfa}},
          "migrate":{"environment":{"DATABASE_URL":url}}
        }}
    def test_valid(self):
        self.assertEqual(module.verify(self.cfg),[])
    def test_bad_ports(self):
        for host in ("0.0.0.0","::",""):
            cfg=copy.deepcopy(self.cfg)
            cfg["services"]["api"]["ports"][0]["host_ip"]=host
            self.assertTrue(module.verify(cfg))
        self.cfg["services"]["db"]["ports"]=[5432]
        self.assertTrue(module.verify(self.cfg))
    def test_bad_secret_without_disclosure(self):
        self.cfg["services"]["api"]["environment"]["MFA_ENCRYPTION_KEY"]="sensitive-test"
        self.assertTrue(module.verify(self.cfg))
        self.assertNotIn("sensitive-test",str(module.verify(self.cfg)))
    def test_proxy_pair(self):
        env=self.cfg["services"]["api"]["environment"]
        env["ABYSSCORE_PROXY_PEER"]="172.18.0.1"
        self.assertTrue(module.verify(self.cfg))
        env["ABYSSCORE_PROXY_SECRET"]="a0b1c2d3e4f56789"*4
        self.assertEqual(module.verify(self.cfg),[])
        env["ABYSSCORE_PROXY_PEER"]="8.8.8.8"
        self.assertTrue(module.verify(self.cfg))
if __name__=="__main__":
    unittest.main()
