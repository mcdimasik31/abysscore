import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

spec=importlib.util.spec_from_file_location("install",Path(__file__).with_name("install-managed-awg.py"))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class Fake:
    def __init__(self,fail=None):
        self.started=False;self.fail=fail;self.calls=[]
    def step(self,name):
        self.calls.append(name)
        if self.fail==name:raise m.Failure("fixture_failure")
    def preflight(self):self.step("preflight")
    def prepare(self):self.step("prepare")
    def start(self):self.started=True;self.step("start")
    def verify(self):self.step("verify")
    def rollback(self):self.step("rollback")
    def finish(self,state,reason=None):return {"status":state,"reason":reason}

class ManagedInstallTests(unittest.TestCase):
    def setUp(self):
        self.value={"container":m.NAME,"interface":m.IFACE,"owner":"a"*32,"imageId":"sha256:"+"b"*64,"containerId":"c"*64}
        self.info={"Name":"/"+m.NAME,"Image":self.value["imageId"],"Id":"c"*64,
            "Config":{"Labels":{m.LABEL:"a"*32}},"HostConfig":{"NetworkMode":"bridge","Privileged":False,
            "PortBindings":{"41113/udp":[{"HostIp":"89.127.210.211","HostPort":"41113"}]}}}

    def test_only_new_container_is_launched_without_build_or_pull(self):
        args=m.launch(self.value,"/usr/bin/amneziawg-go")
        self.assertEqual(args[args.index("--name")+1],m.NAME)
        self.assertEqual(args[args.index("--pull")+1],"never")
        self.assertEqual(args[args.index("--network")+1],"bridge")
        self.assertIn("89.127.210.211:41113:41113/udp",args)
        self.assertIn("NET_ADMIN",args)
        self.assertNotIn("--privileged",args)
        self.assertNotIn("--volumes-from",args)
        self.assertNotIn("/var/run/docker.sock",args)
        self.assertNotIn("amnezia-awg2",args)

    def test_cleanup_needs_nonce_id_name_image_and_expected_network(self):
        m.guard(self.info,self.value,"legacy-id")
        for section,key,bad in ((None,"Name","/amnezia-awg2"),(None,"Id","other"),
            (None,"Image","other"),("HostConfig","NetworkMode","host"),
            ("HostConfig","Privileged",True),("Config","Labels",{m.LABEL:"wrong"}),
            ("HostConfig","PortBindings",{"41112/udp":[{"HostIp":"0.0.0.0","HostPort":"41112"}]})):
            changed=copy.deepcopy(self.info)
            if section:changed[section][key]=bad
            else:changed[key]=bad
            with self.assertRaises(m.Failure):m.guard(changed,self.value,"legacy-id")
        with self.assertRaises(m.Failure):m.guard(self.info,self.value,self.info["Id"])

    def test_untrusted_image_binary_and_state_are_rejected(self):
        with self.assertRaises(m.Failure):m.launch({**self.value,"imageId":"latest"},"/usr/bin/amneziawg-go")
        with self.assertRaises(m.Failure):m.launch(self.value,"/bin/bash")
        with self.assertRaises(m.Failure):m.valid_state({**self.value,"interface":"awg0"})

    def test_keys_are_new_and_existing_peers_are_never_copied(self):
        one=m.files(m.BOOT_SCRIPT);two=m.files(m.BOOT_SCRIPT)
        self.assertNotEqual(one["engine.conf"],two["engine.conf"])
        self.assertNotIn(b"[Peer]",one["engine.conf"])
        self.assertIn(b"HeaderProtectionKey = ",one["engine.conf"])
        self.assertIn(b"RandomTrailers = on",one["engine.conf"])
        self.assertNotIn(b"PrivateKey",one["profile.json"])

    def test_boot_changes_only_own_interface_and_namespace_rules(self):
        text=m.BOOT_SCRIPT
        self.assertIn("awg setconf abyssawg0 /etc/abysscore-awg/engine.conf",text)
        self.assertIn("10.77.0.1/24",text)
        self.assertIn("-s 10.77.0.0/24 -o eth0 -j MASQUERADE",text)
        self.assertNotIn("awg0 ",text.replace("abyssawg0 ",""))
        self.assertNotIn("iptables -F",text)
        self.assertNotIn("iptables -t nat -F",text)

    def test_secret_values_are_not_returned_in_status(self):
        value={**self.value,"status":"installed","serverPublicKey":"fixture","parameters":{"HeaderProtectionKey":"fixture"},
            "privateKey":"PRIVATE_FIXTURE_SECRET","fileHashes":{"profile.json":"fixture"}}
        result=m.public_status(value)
        for key in ("owner","parameters","privateKey","fileHashes","serverPublicKey"):self.assertNotIn(key,result)
        self.assertNotIn("PRIVATE_FIXTURE_SECRET",str(result))

    def test_success_and_rollback_transition(self):
        ops=Fake();self.assertEqual(m.execute(ops)["status"],"installed")
        self.assertEqual(ops.calls,["preflight","prepare","start","verify"])
        for failed in ("preflight","prepare"):
            ops=Fake(failed);self.assertEqual(m.execute(ops)["status"],"failed")
            self.assertNotIn("rollback",ops.calls)
        for failed in ("start","verify"):
            ops=Fake(failed);self.assertEqual(m.execute(ops)["status"],"failed")
            self.assertIn("rollback",ops.calls)

    def test_unconfirmed_cleanup_requires_review(self):
        class Broken(Fake):
            def rollback(self):raise m.Failure("fixture")
        self.assertEqual(m.execute(Broken("verify"))["status"],"needs_review")

    def test_helper_pin_matches_the_rehearsed_source(self):
        raw=Path(m.__file__).with_name("test-awg-isolated-runtime.py").read_bytes().replace(b"\r\n",b"\n")
        digest=hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
        self.assertEqual(digest,m.HELPER_BLOB)

    def test_atomic_private_write_preserves_complete_content(self):
        with tempfile.TemporaryDirectory() as root:
            path=Path(root)/"config"
            m.write(path,b"fixture-one");m.write(path,b"fixture-two")
            self.assertEqual(path.read_bytes(),b"fixture-two")
            self.assertEqual(list(Path(root).iterdir()),[path])

if __name__=="__main__":unittest.main()
