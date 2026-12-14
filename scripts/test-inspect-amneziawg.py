import importlib.util
from pathlib import Path
import unittest

spec=importlib.util.spec_from_file_location("probe",Path(__file__).with_name("inspect-amneziawg.py"))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class PrivacyTests(unittest.TestCase):
    def test_config_values_are_never_returned(self):
        raw=b"[Interface]\nPrivateKey = PRIVATE_FIXTURE_SECRET\nHeaderProtectionKey = HEADER_FIXTURE_SECRET\nJc = 4\nUNKNOWN_PRIVATE_NAME = ignored\n[Peer]\nPresharedKey = PSK_FIXTURE_SECRET\nEndpoint = CLIENT_FIXTURE_SECRET\n"
        value=m.config_summary(raw)
        self.assertEqual(value["peerSections"],1)
        self.assertTrue(value["headerProtectionConfigured"])
        for secret in ("PRIVATE_FIXTURE_SECRET","HEADER_FIXTURE_SECRET","PSK_FIXTURE_SECRET","CLIENT_FIXTURE_SECRET"):
            self.assertNotIn(secret,str(value))
        self.assertEqual(value["interfaceFields"],["HeaderProtectionKey","Jc","PrivateKey"])

    def test_routes_return_networks_not_public_keys(self):
        key="A"*43+"="
        value=m.peer_routes((key+"\t10.8.1.4/32, fd00::4/128\n").encode())
        self.assertEqual(value,{"peerCount":1,"addressBlocks":["10.8.1.0/24","fd00::/64"]})
        self.assertNotIn(key,str(value))

    def test_recent_handshakes_are_counted_without_identifiers(self):
        key="A"*43+"="
        value=m.handshakes((key+" 990\n"+key+" 0\n").encode(),now=1000)
        self.assertEqual(value,{"reportedPeers":2,"recentHandshakes":1})
        self.assertNotIn(key,str(value))
        self.assertIsNone(m.fingerprint(b"PRIVATE_FIXTURE_SECRET"))
        self.assertNotIn(key,m.fingerprint(key.encode()))

    def test_untrusted_paths_versions_and_outputs_are_not_echoed(self):
        self.assertTrue(m.valid_config_path("/opt/amnezia/awg/awg0.conf"))
        for path in ("/etc/shadow","/opt/amnezia/../shadow.conf","/opt/amnezia/\nsecret.conf"):
            self.assertFalse(m.valid_config_path(path))
        self.assertIsNone(m.version(b"PRIVATE_FIXTURE_SECRET"))
        self.assertEqual(m.version(b"amneziawg-tools v1.0.20250903"),"1.0.20250903")
        self.assertEqual(m.config_summary(b"x"*65537),{"readable":False})

    def test_only_read_commands_are_invoked(self):
        import inspect
        source=inspect.getsource(m)
        for forbidden in ('"showconf"','"dump"','"private-key"','"preshared-keys"','"set"','"restart"','"up"','"exec","-e"'):
            self.assertNotIn(forbidden,source)

if __name__=="__main__":unittest.main()
